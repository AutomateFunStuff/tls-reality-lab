import pytest

from app.services.scan_budget import (
    ScanBudget,
    ScanBudgetConfig,
    ScanBudgetError,
    ScanBudgetExhausted,
    BudgetReason,
)


class FakeClock:

    def __init__(self):

        self.now = 100.0

    def __call__(self):

        return self.now

    def advance(self, seconds):

        self.now += seconds


@pytest.fixture
def clock():

    return FakeClock()


# ==========================================
# 1. Default Configuration
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "field, expected",
    [
        ("max_probes", 32),
        ("scan_timeout", 60.0),
        ("probe_timeout", 10.0),
        ("min_interval", 0.25),
    ],
)
def test_default_configuration(field, expected):

    config = ScanBudgetConfig()

    assert getattr(config, field) == expected


# ==========================================
# 2. Invalid Probe Counts
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "value",
    [0, -1, 33, True, 2.5, "12"],
)
def test_invalid_probe_count(value):

    with pytest.raises(ScanBudgetError):

        ScanBudgetConfig(max_probes=value)


# ==========================================
# 3. Invalid Scan Deadlines
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "value",
    [
        0,
        -1,
        61,
        True,
        float("inf"),
        float("nan"),
    ],
)
def test_invalid_scan_timeout(value):

    with pytest.raises(ScanBudgetError):

        ScanBudgetConfig(scan_timeout=value)


# ==========================================
# 4. Invalid Probe Timeouts
# 5 tests
# ==========================================

@pytest.mark.parametrize(
    "value",
    [0, -1, 11, True, "10"],
)
def test_invalid_probe_timeout(value):

    with pytest.raises(ScanBudgetError):

        ScanBudgetConfig(probe_timeout=value)


# ==========================================
# 5. Invalid Rate Intervals
# 5 tests
# ==========================================

@pytest.mark.parametrize(
    "value",
    [0, 0.1, -1, 61, False],
)
def test_invalid_rate_interval(value):

    with pytest.raises(ScanBudgetError):

        ScanBudgetConfig(min_interval=value)


# ==========================================
# 6. Allocation Lifecycle
# 4 tests
# ==========================================

def test_initial_snapshot(clock):

    budget = ScanBudget(clock=clock)

    snapshot = budget.snapshot()

    assert snapshot.allocated_probes == 0

    assert snapshot.remaining_probes == 32

    assert snapshot.remaining_seconds == 60

    assert not snapshot.active

    assert not snapshot.exhausted


def test_first_allocation(clock):

    budget = ScanBudget(clock=clock)

    with budget.probe() as allocation:

        assert allocation.sequence == 1

        assert allocation.timeout_seconds == 10

        assert budget.snapshot().active


def test_allocation_released(clock):

    budget = ScanBudget(clock=clock)

    with budget.probe():

        assert budget.snapshot().active

    assert not budget.snapshot().active

    assert budget.snapshot().allocated_probes == 1


def test_exception_releases_allocation(clock):

    budget = ScanBudget(clock=clock)

    with pytest.raises(RuntimeError):

        with budget.probe():

            raise RuntimeError("Simulated failure")

    assert not budget.snapshot().active

    assert budget.snapshot().allocated_probes == 1


# ==========================================
# 7. Probe Count Enforcement
# 2 tests
# ==========================================

def test_probe_limit(clock):

    budget = ScanBudget(
        ScanBudgetConfig(max_probes=2),
        clock=clock,
    )

    for expected in (1, 2):

        with budget.probe() as allocation:

            assert allocation.sequence == expected

        clock.advance(0.25)

    with pytest.raises(
        ScanBudgetExhausted
    ) as error:

        with budget.probe():

            pytest.fail("Unexpected allocation")

    assert error.value.reason is (
        BudgetReason.PROBE_LIMIT_REACHED
    )


def test_exhausted_probe_snapshot(clock):

    budget = ScanBudget(
        ScanBudgetConfig(max_probes=1),
        clock=clock,
    )

    with budget.probe():

        pass

    snapshot = budget.snapshot()

    assert snapshot.exhausted

    assert snapshot.remaining_probes == 0


# ==========================================
# 8. Deadline Enforcement
# 4 tests
# ==========================================

def test_remaining_timeout_allocation(clock):

    budget = ScanBudget(clock=clock)

    clock.advance(57)

    with budget.probe() as allocation:

        assert allocation.timeout_seconds == 3

        assert allocation.deadline == 160


def test_deadline_reached(clock):

    budget = ScanBudget(clock=clock)

    clock.advance(60)

    with pytest.raises(
        ScanBudgetExhausted
    ) as error:

        with budget.probe():

            pytest.fail("Unexpected allocation")

    assert error.value.reason is (
        BudgetReason.DEADLINE_EXCEEDED
    )


def test_deadline_snapshot(clock):

    budget = ScanBudget(clock=clock)

    clock.advance(70)

    snapshot = budget.snapshot()

    assert snapshot.remaining_seconds == 0

    assert snapshot.exhausted


def test_custom_probe_timeout(clock):

    budget = ScanBudget(
        ScanBudgetConfig(probe_timeout=4),
        clock=clock,
    )

    with budget.probe() as allocation:

        assert allocation.timeout_seconds == 4


# ==========================================
# 9. Rate Enforcement
# 2 tests
# ==========================================

def test_rate_interval_required(clock):

    budget = ScanBudget(clock=clock)

    with budget.probe():

        pass

    with pytest.raises(
        ScanBudgetExhausted
    ) as error:

        with budget.probe():

            pytest.fail("Unexpected allocation")

    assert error.value.reason is (
        BudgetReason.RATE_INTERVAL_REQUIRED
    )

    assert budget.snapshot().allocated_probes == 1

    assert budget.snapshot().retry_after_seconds == 0.25


def test_rate_interval_elapsed(clock):

    budget = ScanBudget(clock=clock)

    with budget.probe():

        pass

    clock.advance(0.25)

    with budget.probe() as allocation:

        assert allocation.sequence == 2


# ==========================================
# 10. Concurrent Allocation Prevention
# 1 test
# ==========================================

def test_active_probe_rejected(clock):

    budget = ScanBudget(clock=clock)

    with budget.probe():

        clock.advance(1)

        with pytest.raises(
            ScanBudgetExhausted
        ) as error:

            with budget.probe():

                pytest.fail("Unexpected allocation")

        assert error.value.reason is (
            BudgetReason.PROBE_ACTIVE
        )

        assert budget.snapshot().allocated_probes == 1


# ==========================================
# 11. Safe Serialization
# 1 test
# ==========================================

def test_snapshot_serialization(clock):

    budget = ScanBudget(clock=clock)

    data = budget.snapshot().to_dict()

    assert set(data) == {
        "max_probes",
        "allocated_probes",
        "remaining_probes",
        "elapsed_seconds",
        "remaining_seconds",
        "active",
        "exhausted",
        "retry_after_seconds",
    }
