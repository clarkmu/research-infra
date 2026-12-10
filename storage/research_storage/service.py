"""Bounded, fail-closed execution boundary for persistent storage.

Ported from Spark Chat V2 ``server/sparkchat/storage/root.py`` (``StorageService``,
``ProcessAccounting``) at c07675bf, itself proven on the NAS in Spark Chat v1. Changes:
the validator is ``rootcheck.validate_persistent_root`` for a storage-config document;
failure reasons carry their class (configuration or unavailable); status adds the
validated root's content-free facts.

* Every storage call (validation, probes, operations) runs on a dedicated daemon thread,
  so a hung NFS call never blocks the caller beyond its timeout.
* Operation slots and the single probe are accounted process-wide; when every slot is
  busy callers fail fast (``capacity_exhausted``); nothing queues and no replacement
  threads are created for stuck ones.
* A periodic probe revalidates the root from its path; a changed identity retires the old
  descriptor; a failure, a storage errno in any operation, or a timeout opens the circuit
  (``unavailable``) until a later probe succeeds. A success older than ``freshness`` no
  longer proves availability.
"""
from __future__ import annotations

import asyncio
import logging
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from . import rootcheck as rc
from .errors import STORAGE_ERRNOS

log = logging.getLogger("research_storage")

INITIALIZING = "initializing"
AVAILABLE = "available"
UNAVAILABLE = "unavailable"


class Unavailable(Exception):
    """Typed, content-free unavailability (reason and class for operators)."""

    def __init__(self, reason: str, category: str = rc.UNAVAILABLE):
        super().__init__(reason)
        self.reason = reason
        self.category = category


@dataclass(frozen=True)
class ServiceSettings:
    workers: int = 8
    operation_timeout: float = 30.0
    long_timeout: float = 3600.0
    probe_interval: float = 10.0
    probe_timeout: float = 5.0
    # Seconds a caller may wait for a free worker before capacity_exhausted (RI-3b API: 2.0).
    # 0 keeps RI-3a's fail-fast admission. Bounded: a hung root cannot queue callers forever.
    admission_wait: float = 0.0

    @property
    def freshness(self) -> float:
        return self.probe_interval + 2 * self.probe_timeout


class ProcessAccounting:
    def __init__(self):
        self.lock = threading.Lock()
        self.operations = 0
        self.probe = False


PROCESS_ACCOUNTING = ProcessAccounting()


class StorageService:
    def __init__(self, config: dict, settings: ServiceSettings = ServiceSettings(), *,
                 validator: Callable[[dict], rc.ValidatedRoot] | None = None,
                 clock: Callable[[], float] = time.monotonic, accounting: ProcessAccounting | None = None):
        self.config = config
        self.settings = settings
        self._validate = validator or rc.validate_persistent_root
        self._clock = clock
        self._accounting = accounting or PROCESS_ACCOUNTING
        self._lock = threading.Lock()
        self._handle: rc.ValidatedRoot | None = None
        self._state = INITIALIZING
        self._reason: str | None = "not_yet_validated"
        self._category: str | None = rc.UNAVAILABLE
        self._last_success: float | None = None
        self._probe_started: float | None = None
        self._failure_epoch = 0
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._scheduler: threading.Thread | None = None

    # -- lifecycle ----------------------------------------------------------
    def start(self) -> None:
        if self._scheduler is not None or self._stop.is_set():
            return
        self._scheduler = threading.Thread(target=self._schedule, name="ri-storage-scheduler", daemon=True)
        self._scheduler.start()

    def stop(self, timeout: float = 1.0) -> None:
        self._stop.set()
        self._wake.set()
        if self._scheduler is not None and self._scheduler is not threading.current_thread():
            self._scheduler.join(timeout)
        with self._lock:
            handle, self._handle = self._handle, None
            self._state, self._reason, self._category = UNAVAILABLE, "stopped", rc.UNAVAILABLE
            self._failure_epoch += 1
        if handle is not None:
            handle.retire()

    def wait_ready(self, timeout: float = 10.0) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            status = self.status()
            if status["state"] != INITIALIZING:
                return status
            time.sleep(0.01)
        return self.status()

    # -- status -------------------------------------------------------------
    def status(self) -> dict[str, Any]:
        """Content-free snapshot from memory; never calls storage."""
        with self._lock:
            state, reason, category = self._effective_locked()
            handle = self._handle
        with self._accounting.lock:
            busy, probe = self._accounting.operations, self._accounting.probe
        exhausted = state == AVAILABLE and busy >= self.settings.workers
        status = {"state": state, "available": state == AVAILABLE and not exhausted,
                  "reason": "capacity_exhausted" if exhausted else reason,
                  "category": None if state == AVAILABLE and not exhausted else category,
                  "busy_slots": busy, "total_slots": self.settings.workers, "probe_in_flight": probe}
        if state == AVAILABLE and handle is not None:
            status["root"] = handle.summary()
        return status

    def _effective_locked(self):
        if self._state == AVAILABLE and (self._last_success is None
                                         or self._clock() - self._last_success > self.settings.freshness):
            return UNAVAILABLE, "validation_stale", rc.UNAVAILABLE
        return self._state, self._reason, self._category

    def _set_unavailable(self, reason: str, category: str = rc.UNAVAILABLE) -> None:
        with self._lock:
            if self._stop.is_set():
                return
            changed = self._state != UNAVAILABLE or self._reason != reason
            self._state, self._reason, self._category = UNAVAILABLE, reason, category
            self._failure_epoch += 1
        if changed:
            log.warning("persistent research storage unavailable: %s", reason)
        self._wake.set()

    # -- probes -------------------------------------------------------------
    def request_probe(self) -> None:
        self._wake.set()

    def _schedule(self) -> None:
        next_probe = self._clock()
        tick = max(min(self.settings.probe_interval, self.settings.probe_timeout) / 4, 0.01)
        while not self._stop.is_set():
            now = self._clock()
            with self._lock:
                started = self._probe_started
            if started is not None:
                self._wake.clear()
                if now - started > self.settings.probe_timeout:
                    self._set_unavailable("validation_timeout")
                    self._wake.clear()
            elif now >= next_probe or self._wake.is_set():
                self._wake.clear()
                if self._start_probe():
                    next_probe = now + self.settings.probe_interval
            self._wake.wait(tick)

    def _start_probe(self) -> bool:
        with self._accounting.lock:
            busy, self._accounting.probe = self._accounting.probe, True
        if busy:
            self._set_unavailable("probe_busy")
            self._wake.clear()
            return False
        with self._lock:
            self._probe_started = self._clock()
            epoch = self._failure_epoch
        try:
            threading.Thread(target=self._probe, args=(epoch,), name="ri-storage-probe", daemon=True).start()
        except BaseException:
            with self._lock:
                self._probe_started = None
            with self._accounting.lock:
                self._accounting.probe = False
            self._set_unavailable("thread_unavailable")
            return False
        return True

    def _probe(self, epoch: int) -> None:
        handle, reason, category, rerun = None, None, rc.UNAVAILABLE, False
        try:
            try:
                handle = self._validate(self.config)
            except rc.RootValidationError as exc:
                reason, category = exc.reason, exc.category
            except OSError as exc:
                reason = "storage_error" if exc.errno in STORAGE_ERRNOS else "validation_failed"
                category = rc.UNAVAILABLE if exc.errno in STORAGE_ERRNOS else rc.CONFIGURATION
            except Exception:  # noqa: BLE001 - a probe thread never dies silently
                reason, category = "validation_failed", rc.CONFIGURATION
            retire = []
            with self._lock:
                self._probe_started = None
                if self._stop.is_set():
                    retire.append(handle)
                elif handle is not None and self._failure_epoch != epoch:
                    retire.append(handle)
                    rerun = True
                elif handle is not None:
                    current = self._handle
                    if current is not None and current.identity == handle.identity:
                        retire.append(handle)
                    else:
                        retire.append(current)
                        self._handle = handle
                    self._state, self._reason, self._category = AVAILABLE, None, None
                    self._last_success = self._clock()
                else:
                    retire.append(self._handle)
                    self._handle = None
                    self._state, self._reason, self._category = UNAVAILABLE, reason, category
                    self._failure_epoch += 1
            for item in retire:
                if item is not None:
                    item.retire()
        finally:
            with self._accounting.lock:
                self._accounting.probe = False
        if reason is not None:
            log.warning("persistent research storage validation failed: %s (%s)", reason, category)
        if rerun:
            self._wake.set()

    # -- operations ---------------------------------------------------------
    def _admit(self) -> rc.ValidatedRoot:
        with self._lock:
            state, reason, category = self._effective_locked()
            handle = self._handle
        if state != AVAILABLE or handle is None:
            raise Unavailable(reason or "unavailable", category or rc.UNAVAILABLE)
        deadline = time.monotonic() + self.settings.admission_wait
        while True:
            with self._accounting.lock:
                if self._accounting.operations < self.settings.workers:
                    self._accounting.operations += 1
                    break
            if time.monotonic() >= deadline:
                raise Unavailable("capacity_exhausted")
            time.sleep(0.002)
        if not handle.acquire():
            self._release_slot()
            raise Unavailable("storage_rebinding")
        return handle

    def _release_slot(self) -> None:
        with self._accounting.lock:
            self._accounting.operations -= 1

    def _spawn(self, handle, operation, done) -> None:
        try:
            threading.Thread(target=self._execute, args=(handle, operation, done), name="ri-storage-op",
                             daemon=True).start()
        except BaseException:
            handle.release()
            self._release_slot()
            raise Unavailable("thread_unavailable") from None

    def _execute(self, handle, operation, done) -> None:
        try:
            try:
                result = operation(handle)
            except OSError as exc:
                if exc.errno in STORAGE_ERRNOS:
                    self._set_unavailable("storage_error")
                    outcome = (None, Unavailable("storage_error"))
                else:
                    outcome = (None, exc)
            except BaseException as exc:  # noqa: BLE001 - delivered to the caller
                outcome = (None, exc)
            else:
                outcome = (result, None)
            try:
                done(*outcome)
            except BaseException:  # noqa: BLE001
                log.debug("storage result delivery failed", exc_info=True)
        finally:
            handle.release()
            self._release_slot()

    def run(self, operation: Callable[[rc.ValidatedRoot], Any], timeout: float | None = None) -> Any:
        """Synchronous caller (never on an event loop thread)."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise RuntimeError("StorageService.run must not be called on an event loop thread")
        handle = self._admit()
        finished = threading.Event()
        box: list = [None, None]

        def done(result, error):
            box[0], box[1] = result, error
            finished.set()

        self._spawn(handle, operation, done)
        if not finished.wait(self.settings.operation_timeout if timeout is None else timeout):
            self._set_unavailable("operation_timeout")
            raise Unavailable("operation_timeout")
        if box[1] is not None:
            raise box[1]
        return box[0]

    async def run_async(self, operation: Callable[[rc.ValidatedRoot], Any], timeout: float | None = None) -> Any:
        """Event-loop caller; uses neither the loop nor the default executor for storage."""
        handle = self._admit()
        loop = asyncio.get_running_loop()
        future = loop.create_future()
        future.add_done_callback(lambda f: f.cancelled() or f.exception())

        def deliver(result, error):
            if not future.done():
                future.set_exception(error) if error is not None else future.set_result(result)

        def done(result, error):
            try:
                loop.call_soon_threadsafe(deliver, result, error)
            except RuntimeError:
                pass

        try:
            self._spawn(handle, operation, done)
        except Unavailable:
            future.cancel()
            raise
        try:
            return await asyncio.wait_for(asyncio.shield(future),
                                          self.settings.operation_timeout if timeout is None else timeout)
        except asyncio.TimeoutError:
            self._set_unavailable("operation_timeout")
            raise Unavailable("operation_timeout") from None
