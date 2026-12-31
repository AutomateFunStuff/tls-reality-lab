import math
import time

from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from threading import Lock
from typing import Iterator


MAX_TOTAL_PROBES = 32

MAX_SCAN_SECONDS = 60.0

MAX_PROBE_SECONDS = 10.0

MIN_PROBE_INTERVAL = 0.25


# ==========================================
# 1. Budget Errors
# ==========================================

class ScanBudgetError(ValueError):
    pass


class BudgetReason(str, Enum):

    PROBE_LIMIT_REACHED = "PROBE_LIMIT_REACHED"

    DEADLINE_EXCEEDED = "DEADLINE_EXCEEDED"

    PROBE_ACTIVE = "PROBE_ACTIVE"

    RATE_INTERVAL_REQUIRED = "RATE_INTERVAL_REQUIRED"


class ScanBudgetExhausted(RuntimeError):

    def __init__(self, reason: BudgetReason):

        self.reason = reason

        super().__init__(reason.value)


# ==========================================
# 2. Numeric Policy Validation
# ==========================================

def validate_number(
    value,
    minimum,
    maximum,
):

    if type(value) not in (int, float):

        raise ScanBudgetError(
            "Invalid numeric budget setting."
        )

    if not minimum <= value <= maximum:

        raise ScanBudgetError(
            "Budget setting outside allowed range."
        )

    if not math.isfinite(value):

        raise ScanBudgetError(
            "Budget setting must be finite."
        )


# ==========================================
# 3. Immutable Budget Configuration
# ==========================================

@dataclass(frozen=True, slots=True)
class ScanBudgetConfig:

    max_probes: int = MAX_TOTAL_PROBES

    scan_timeout: float = MAX_SCAN_SECONDS

    probe_timeout: float = MAX_PROBE_SECONDS

    min_interval: float = MIN_PROBE_INTERVAL

    def __post_init__(self):

        if (
            type(self.max_probes) is not int
            or not 1 <= self.max_probes <= MAX_TOTAL_PROBES
        ):

            raise ScanBudgetError(
                "Invalid maximum probe count."
            )

        validate_number(
            self.scan_timeout,
            0.001,
            MAX_SCAN_SECONDS,
        )

        validate_number(
            self.probe_timeout,
            0.001,
            MAX_PROBE_SECONDS,
        )

        validate_number(
            self.min_interval,
            MIN_PROBE_INTERVAL,
            MAX_SCAN_SECONDS,
        )


# ==========================================
# 4. Immutable Probe Allocation
# ==========================================

@dataclass(frozen=True, slots=True)
class ProbeAllocation:

    sequence: int

    timeout_seconds: float

    allocated_at: float

    deadline: float


# ==========================================
# 5. Budget Snapshot
# ==========================================

@dataclass(frozen=True, slots=True)
class ScanBudgetSnapshot:

    max_probes: int

    allocated_probes: int

    remaining_probes: int

    elapsed_seconds: float

    remaining_seconds: float

    active: bool

    exhausted: bool

    retry_after_seconds: float

    def to_dict(self):

        return {
            "max_probes": self.max_probes,
            "allocated_probes": self.allocated_probes,
            "remaining_probes": self.remaining_probes,
            "elapsed_seconds": self.elapsed_seconds,
            "remaining_seconds": self.remaining_seconds,
            "active": self.active,
            "exhausted": self.exhausted,
            "retry_after_seconds": self.retry_after_seconds,
        }


# ==========================================
# 6. Shared Scan Budget Manager
# ==========================================

class ScanBudget:

    def __init__(
        self,
        config: ScanBudgetConfig | None = None,
        *,
        clock=None,
    ):

        if config is None:

            config = ScanBudgetConfig()

        if not isinstance(
            config,
            ScanBudgetConfig,
        ):

            raise ScanBudgetError(
                "Invalid budget configuration."
            )

        self._config = config

        self._clock = (
            time.monotonic
            if clock is None
            else clock
        )

        self._lock = Lock()

        self._started = self._clock()

        self._deadline = (
            self._started
            + config.scan_timeout
        )

        self._allocated = 0

        self._last_allocation = None

        self._active = False

    @property
    def config(self):

        return self._config

    def _remaining_time(self, now):

        return max(
            0.0,
            self._deadline - now,
        )

    def _retry_after(self, now):

        if self._last_allocation is None:

            return 0.0

        return max(
            0.0,
            self._config.min_interval
            - (now - self._last_allocation),
        )

    def snapshot(self) -> ScanBudgetSnapshot:

        with self._lock:

            now = self._clock()

            remaining_time = (
                self._remaining_time(now)
            )

            remaining_probes = (
                self._config.max_probes
                - self._allocated
            )

            return ScanBudgetSnapshot(
                max_probes=self._config.max_probes,
                allocated_probes=self._allocated,
                remaining_probes=remaining_probes,
                elapsed_seconds=max(
                    0.0,
                    now - self._started,
                ),
                remaining_seconds=remaining_time,
                active=self._active,
                exhausted=(
                    remaining_probes == 0
                    or remaining_time == 0
                ),
                retry_after_seconds=(
                    self._retry_after(now)
                ),
            )

    def _allocate(self) -> ProbeAllocation:

        with self._lock:

            now = self._clock()

            remaining = self._remaining_time(now)

            if remaining <= 0:

                raise ScanBudgetExhausted(
                    BudgetReason.DEADLINE_EXCEEDED
                )

            if self._active:

                raise ScanBudgetExhausted(
                    BudgetReason.PROBE_ACTIVE
                )

            if (
                self._allocated
                >= self._config.max_probes
            ):

                raise ScanBudgetExhausted(
                    BudgetReason.PROBE_LIMIT_REACHED
                )

            if self._retry_after(now) > 0:

                raise ScanBudgetExhausted(
                    BudgetReason.RATE_INTERVAL_REQUIRED
                )

            timeout = min(
                remaining,
                self._config.probe_timeout,
            )

            self._allocated += 1

            self._last_allocation = now

            self._active = True

            return ProbeAllocation(
                sequence=self._allocated,
                timeout_seconds=timeout,
                allocated_at=now,
                deadline=now + timeout,
            )

    @contextmanager
    def probe(self) -> Iterator[ProbeAllocation]:

        allocation = self._allocate()

        try:

            yield allocation

        finally:

            with self._lock:

                self._active = False
