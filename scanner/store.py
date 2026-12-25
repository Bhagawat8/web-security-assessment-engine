"""Thread-safe in-memory scan storage and bounded background execution manager."""

from __future__ import annotations

import atexit
from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
import logging
import threading
import uuid
import weakref

from .engine import ScanEngine
from .models import ScanConfig, ScanRecord, utc_now_iso
from .redaction import redact_text

logger = logging.getLogger("secops.scanner")

DEFAULT_MAX_WORKERS = 2
DEFAULT_MAX_SCANS = 100


class ScanStore:
    """Thread-safe bounded in-memory store for finalized and running ScanRecords."""

    def __init__(self, *, max_scans: int = DEFAULT_MAX_SCANS) -> None:
        self._max_scans = max(1, max_scans)
        self._lock = threading.Lock()
        self._records: OrderedDict[str, ScanRecord] = OrderedDict()

    def put(self, record: ScanRecord) -> None:
        with self._lock:
            self._records[record.scan_id] = record
            self._records.move_to_end(record.scan_id)
            while len(self._records) > self._max_scans:
                # Prefer evicting the oldest completed scan before touching running ones.
                evict_key = None
                for key, existing in self._records.items():
                    if existing.status != "running":
                        evict_key = key
                        break
                if evict_key is None:
                    evict_key = next(iter(self._records))
                self._records.pop(evict_key, None)

    def get(self, scan_id: str) -> ScanRecord | None:
        with self._lock:
            return self._records.get(scan_id)

    def list_recent(self, *, limit: int = 25) -> list[ScanRecord]:
        with self._lock:
            items = list(self._records.values())
        items.reverse()
        return items[: max(1, limit)]


class ScanManager:
    """Coordinates scan creation, bounded worker execution, and store updates."""

    def __init__(
        self,
        engine: ScanEngine | None = None,
        store: ScanStore | None = None,
        *,
        max_workers: int = DEFAULT_MAX_WORKERS,
    ) -> None:
        self.engine = engine or ScanEngine()
        self.store = store or ScanStore()
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, max_workers),
            thread_name_prefix="secops-scan",
        )
        self._closed = False
        self_ref = weakref.ref(self)

        def _cleanup_on_exit() -> None:
            mgr = self_ref()
            if mgr is not None:
                mgr.shutdown(wait=False, cancel_futures=True)

        atexit.register(_cleanup_on_exit)

    def _create_placeholder(self, config: ScanConfig) -> ScanRecord:
        scan_id = str(uuid.uuid4())
        record = ScanRecord(
            scan_id=scan_id,
            target_origin=config.target_origin,
            mode=config.mode,
            status="running",
            created_at=utc_now_iso(),
            config_summary=config.to_safe_dict(),
        )
        self.store.put(record)
        return record

    def _execute(self, scan_id: str, config: ScanConfig) -> ScanRecord:
        finalized = self.engine.run(config, scan_id=scan_id)
        self.store.put(finalized)
        return finalized

    def _handle_future_done(
        self,
        scan_id: str,
        target_origin: str,
        mode: str,
        secrets: tuple[str, ...],
        future: Future[ScanRecord],
    ) -> None:
        if future.cancelled():
            return
        exc = future.exception()
        if exc is None:
            return
        safe_err = redact_text(f"{type(exc).__name__}: {exc}", secrets)
        logger.error("Scan worker crashed unexpectedly for %s: %s", scan_id, safe_err)
        self.store.put(
            ScanRecord(
                scan_id=scan_id,
                target_origin=target_origin,
                mode=mode,  # type: ignore[arg-type]
                status="failed",
                completed_at=utc_now_iso(),
                errors=[f"Background worker failure: {safe_err}"],
            )
        )

    def start_async(self, config: ScanConfig) -> ScanRecord:
        """Register a running scan and execute it on the bounded worker pool."""
        placeholder = self._create_placeholder(config)
        future = self._executor.submit(self._execute, placeholder.scan_id, config)
        secrets = config.secrets()
        future.add_done_callback(
            lambda fut: self._handle_future_done(
                placeholder.scan_id,
                placeholder.target_origin,
                placeholder.mode,
                secrets,
                fut,
            )
        )
        return placeholder

    def run_sync(self, config: ScanConfig) -> ScanRecord:
        """Register and execute a scan synchronously, storing the finalized result."""
        placeholder = self._create_placeholder(config)
        return self._execute(placeholder.scan_id, config)

    def get(self, scan_id: str) -> ScanRecord | None:
        return self.store.get(scan_id)

    def list_recent(self, *, limit: int = 25) -> list[ScanRecord]:
        return self.store.list_recent(limit=limit)

    def shutdown(self, *, wait: bool = True, cancel_futures: bool = False) -> None:
        if not self._closed:
            self._closed = True
            self._executor.shutdown(wait=wait, cancel_futures=cancel_futures)
