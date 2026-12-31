import math
import os
import selectors
import signal
import subprocess
import time

from dataclasses import dataclass, field


DEFAULT_TIMEOUT_SECONDS = 10
DEFAULT_MAX_OUTPUT_BYTES = 65536
READ_CHUNK_BYTES = 4096


class ProcessExecutionError(RuntimeError):
    """Sanitized subprocess execution failure."""


class ProcessTimeoutError(ProcessExecutionError):
    """Process exceeded its execution deadline."""


class ProcessOutputLimitError(ProcessExecutionError):
    """Process exceeded its output budget."""


@dataclass(frozen=True, slots=True)
class BoundedProcessResult:

    returncode: int

    stdout: bytes = field(repr=False)

    stderr: bytes = field(repr=False)

    duration_seconds: float

    @property
    def output_bytes(self) -> int:

        return len(self.stdout) + len(self.stderr)


def validate_process_policy(
    command: tuple[str, ...],
    timeout: float,
    max_output_bytes: int,
) -> None:

    if (
        not isinstance(command, tuple)
        or not command
        or not all(
            isinstance(arg, str)
            and arg
            and "\x00" not in arg
            for arg in command
        )
    ):
        raise ProcessExecutionError(
            "Invalid process command."
        )

    if not os.path.isabs(command[0]):

        raise ProcessExecutionError(
            "Absolute executable path required."
        )

    if (
        type(timeout) not in (int, float)
        or not math.isfinite(timeout)
        or not 0 < timeout <= 60
    ):
        raise ProcessExecutionError(
            "Invalid execution timeout."
        )

    if (
        type(max_output_bytes) is not int
        or not 0 < max_output_bytes <= 262144
    ):
        raise ProcessExecutionError(
            "Invalid output limit."
        )


def terminate_process(
    process: subprocess.Popen,
) -> None:

    try:

        os.killpg(process.pid, signal.SIGKILL)

    except ProcessLookupError:

        pass

    try:

        process.wait(timeout=2)

    except subprocess.TimeoutExpired:

        raise ProcessExecutionError(
            "Process cleanup failed."
        ) from None


def run_bounded_process(
    command: tuple[str, ...],
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> BoundedProcessResult:

    validate_process_policy(
        command,
        timeout,
        max_output_bytes,
    )

    environment = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "OPENSSL_CONF": os.devnull,
    }

    started = time.monotonic()

    deadline = started + timeout

    buffers = {
        "stdout": bytearray(),
        "stderr": bytearray(),
    }

    total_bytes = 0

    try:

        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=environment,
            start_new_session=True,
            close_fds=True,
            bufsize=0,
        )

    except OSError:

        raise ProcessExecutionError(
            "Unable to start process."
        ) from None

    completed = False

    try:

        with selectors.DefaultSelector() as selector:

            for name in ("stdout", "stderr"):

                stream = getattr(process, name)

                os.set_blocking(
                    stream.fileno(),
                    False,
                )

                selector.register(
                    stream,
                    selectors.EVENT_READ,
                    data=name,
                )

            while selector.get_map():

                remaining = deadline - time.monotonic()

                if remaining <= 0:

                    raise ProcessTimeoutError(
                        "Process deadline exceeded."
                    )

                events = selector.select(
                    timeout=remaining
                )

                for key, _ in events:

                    if time.monotonic() >= deadline:

                        raise ProcessTimeoutError(
                            "Process deadline exceeded."
                        )

                    try:

                        chunk = os.read(
                            key.fd,
                            min(
                                READ_CHUNK_BYTES,
                                max_output_bytes
                                - total_bytes + 1,
                            ),
                        )

                    except BlockingIOError:

                        continue

                    if not chunk:

                        selector.unregister(
                            key.fileobj
                        )

                        continue

                    if (
                        total_bytes + len(chunk)
                        > max_output_bytes
                    ):

                        raise ProcessOutputLimitError(
                            "Process output limit exceeded."
                        )

                    buffers[key.data].extend(chunk)

                    total_bytes += len(chunk)

        remaining = deadline - time.monotonic()

        if remaining <= 0:

            raise ProcessTimeoutError(
                "Process deadline exceeded."
            )

        try:

            returncode = process.wait(
                timeout=remaining
            )

        except subprocess.TimeoutExpired:

            raise ProcessTimeoutError(
                "Process deadline exceeded."
            ) from None

        result = BoundedProcessResult(
            returncode=returncode,
            stdout=bytes(buffers["stdout"]),
            stderr=bytes(buffers["stderr"]),
            duration_seconds=(
                time.monotonic() - started
            ),
        )

        completed = True

        return result

    except OSError:

        raise ProcessExecutionError(
            "Process communication failed."
        ) from None

    finally:

        try:

            if not completed:

                terminate_process(process)

        finally:

            for stream in (
                process.stdout,
                process.stderr,
            ):

                if stream is not None:

                    stream.close()

            buffers["stdout"].clear()
            buffers["stderr"].clear()
