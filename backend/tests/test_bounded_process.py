import os
import sys

from dataclasses import FrozenInstanceError

import pytest

from app.services.bounded_process import (
    ProcessExecutionError,
    ProcessTimeoutError,
    ProcessOutputLimitError,
    run_bounded_process,
)


def python_command(code):

    return (
        sys.executable,
        "-c",
        code,
    )


# ==========================================
# 1. Successful execution - 6 tests
# ==========================================

def test_stdout_capture():

    result = run_bounded_process(
        python_command("print('hello')")
    )

    assert result.stdout == b"hello\n"
    assert result.returncode == 0


def test_stderr_capture():

    result = run_bounded_process(
        python_command(
            "import sys; "
            "sys.stderr.write('diagnostic')"
        )
    )

    assert result.stderr == b"diagnostic"


def test_combined_output():

    result = run_bounded_process(
        python_command(
            "import sys; "
            "sys.stdout.write('abc'); "
            "sys.stderr.write('xyz')"
        )
    )

    assert result.output_bytes == 6


def test_nonzero_exit():

    result = run_bounded_process(
        python_command(
            "import sys; sys.exit(7)"
        )
    )

    assert result.returncode == 7


def test_empty_output():

    result = run_bounded_process(
        python_command("pass")
    )

    assert result.output_bytes == 0


def test_execution_duration():

    result = run_bounded_process(
        python_command("pass")
    )

    assert result.duration_seconds >= 0


# ==========================================
# 2. Output limits - 6 tests
# ==========================================

@pytest.mark.parametrize(
    "stream",
    ["stdout", "stderr"],
)
def test_output_limit_exceeded(stream):

    with pytest.raises(ProcessOutputLimitError):

        run_bounded_process(
            python_command(
                f"import sys; "
                f"sys.{stream}.write('A' * 10000)"
            ),
            max_output_bytes=1024,
        )


def test_exact_output_limit():

    result = run_bounded_process(
        python_command(
            "import sys; "
            "sys.stdout.write('A' * 1024)"
        ),
        max_output_bytes=1024,
    )

    assert result.output_bytes == 1024


def test_combined_output_limit():

    with pytest.raises(ProcessOutputLimitError):

        run_bounded_process(
            python_command(
                "import sys; "
                "sys.stdout.write('A' * 600); "
                "sys.stderr.write('B' * 600)"
            ),
            max_output_bytes=1024,
        )


def test_continuous_output_terminated():

    with pytest.raises(ProcessOutputLimitError):

        run_bounded_process(
            python_command(
                "import os\n"
                "while True:\n"
                "    os.write(1, b'A' * 4096)\n"
            ),
            max_output_bytes=8192,
            timeout=5,
        )


def test_both_streams_drained():

    result = run_bounded_process(
        python_command(
            "import os; "
            "os.write(1, b'A' * 32768); "
            "os.write(2, b'B' * 32768)"
        ),
        max_output_bytes=65536,
    )

    assert result.output_bytes == 65536


# ==========================================
# 3. Deadline enforcement - 3 tests
# ==========================================

def test_sleeping_process_timeout():

    with pytest.raises(ProcessTimeoutError):

        run_bounded_process(
            python_command(
                "import time; time.sleep(30)"
            ),
            timeout=0.5,
        )


def test_partial_output_timeout():

    with pytest.raises(ProcessTimeoutError):

        run_bounded_process(
            python_command(
                "import time; "
                "print('started', flush=True); "
                "time.sleep(30)"
            ),
            timeout=0.5,
        )


def test_closed_pipes_timeout():

    with pytest.raises(ProcessTimeoutError):

        run_bounded_process(
            python_command(
                "import os, time; "
                "os.close(1); os.close(2); "
                "time.sleep(30)"
            ),
            timeout=0.5,
        )


# ==========================================
# 4. Execution policy - 10 tests
# ==========================================

@pytest.mark.parametrize(
    "command",
    [
        (),
        "python",
        ("python", "-V"),
        (sys.executable, "\x00"),
        (sys.executable, 123),
    ],
)
def test_invalid_command(command):

    with pytest.raises(ProcessExecutionError):

        run_bounded_process(command)


@pytest.mark.parametrize(
    "timeout",
    [0, -1, float("inf")],
)
def test_invalid_timeout(timeout):

    with pytest.raises(ProcessExecutionError):

        run_bounded_process(
            python_command("pass"),
            timeout=timeout,
        )


@pytest.mark.parametrize(
    "limit",
    [0, 262145],
)
def test_invalid_output_budget(limit):

    with pytest.raises(ProcessExecutionError):

        run_bounded_process(
            python_command("pass"),
            max_output_bytes=limit,
        )


# ==========================================
# 5. Security controls - 5 tests
# ==========================================

def test_stdin_disabled():

    result = run_bounded_process(
        python_command(
            "import sys; "
            "print(len(sys.stdin.read()))"
        )
    )

    assert result.stdout == b"0\n"


def test_environment_not_inherited(monkeypatch):

    monkeypatch.setenv(
        "TLS_LAB_TEST_SECRET",
        "example-value",
    )

    monkeypatch.setenv(
        "SSLKEYLOGFILE",
        "/tmp/test-keylog",
    )

    result = run_bounded_process(
        python_command(
            "import os; "
            "print(os.getenv('TLS_LAB_TEST_SECRET')); "
            "print(os.getenv('SSLKEYLOGFILE'))"
        )
    )

    assert result.stdout == b"None\nNone\n"


def test_shell_not_interpreted():

    result = run_bounded_process(
        (
            sys.executable,
            "-c",
            "import sys; print(sys.argv[1])",
            "$(echo unexpected)",
        )
    )

    assert result.stdout == (
        b"$(echo unexpected)\n"
    )


def test_output_hidden_from_repr():

    result = run_bounded_process(
        python_command(
            "print('private-test-output')"
        )
    )

    assert "private-test-output" not in repr(result)

    with pytest.raises(FrozenInstanceError):

        result.returncode = 99


def test_missing_executable():

    with pytest.raises(ProcessExecutionError):

        run_bounded_process(
            ("/nonexistent/tls-lab/executable",)
        )
