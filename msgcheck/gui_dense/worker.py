"""Background parsing worker and controller with cancellation and generation gate."""
from __future__ import annotations

from dataclasses import dataclass
import os
import threading
import time

from PySide6.QtCore import QCoreApplication, QObject, QThread, Signal

from ..capture import CaptureDocument, capture_from_bytes, capture_from_text
from ..insight.bulk import BulkReport, analyze_capture, render_bulk_brief
from ..insight.export import build_export_insight
from ..insight.model import InsightReport


class CancelledError(Exception):
    """Raised inside the worker when the active request was cancelled."""


class WorkerError(Exception):
    """User-facing error raised by the worker (message is shown verbatim)."""


@dataclass(frozen=True)
class ParseRequest:
    generation: int
    kind: str                  # "file" | "bytes" | "text"
    name: str
    path: str | None = None
    data: bytes | None = None
    text: str | None = None


@dataclass
class ParseResult:
    generation: int
    capture: CaptureDocument
    bulk: BulkReport
    insight: InsightReport
    summary_text: str
    elapsed_ms: float
    request_kind: str
    path: str | None = None


def analyze_request(request: ParseRequest, cancel_event: threading.Event,
                    progress) -> ParseResult:
    """Default analyzer; runs in the worker thread."""
    def check() -> None:
        if cancel_event.is_set():
            raise CancelledError()

    progress(2)
    t0 = time.perf_counter()
    if request.kind == "file":
        try:
            with open(request.path or "", "rb") as fh:
                data = fh.read()
        except OSError as exc:
            raise WorkerError(f"无法读取日志：{exc.strerror or exc}") from exc
        cap = capture_from_bytes(data, os.path.basename(request.path or ""), 1)
    elif request.kind == "bytes":
        cap = capture_from_bytes(request.data or b"", request.name or "<数据>", 1)
    else:
        cap = capture_from_text(request.text or "", request.name or "粘贴日志", 1)
    check()
    progress(25)
    insight = build_export_insight([cap], protocol="auto", version="auto", profile="auto")
    check()
    progress(55)
    bulk = analyze_capture(cap, protocol="auto", version="auto", profile="auto")
    check()
    progress(85)
    summary = render_bulk_brief(bulk)
    check()
    progress(100)
    elapsed = (time.perf_counter() - t0) * 1000.0
    return ParseResult(request.generation, cap, bulk, insight, summary,
                       elapsed, request.kind, request.path)


class _ParseThread(QThread):
    """Runs one analyzer invocation in a plain thread (no thread event loop).

    Using a QThread subclass whose ``run()`` executes the analyzer directly
    avoids relying on ``QThread.quit()``.  Qt emits ``started`` before the
    default ``run()`` enters its event loop, so a ``quit()`` triggered by the
    worker slot would be lost and the thread would spin forever; a direct
    ``run()`` simply returns when the analyzer finishes (or is cancelled).
    """

    progressed = Signal(int, int)
    done = Signal(int, object)
    failed = Signal(int, str)
    wasCancelled = Signal(int)

    def __init__(self, analyzer, request: ParseRequest,
                 cancel_event: threading.Event, parent=None) -> None:
        super().__init__(parent)
        self._analyzer = analyzer
        self._request = request
        self._cancel_event = cancel_event

    def run(self) -> None:  # noqa: D401 - QThread entry point
        gen = self._request.generation
        try:
            result = self._analyzer(
                self._request, self._cancel_event,
                lambda pct: self.progressed.emit(gen, int(pct)))
            self.done.emit(gen, result)
        except CancelledError:
            self.wasCancelled.emit(gen)
        except WorkerError as exc:
            self.failed.emit(gen, str(exc))
        except Exception as exc:
            self.failed.emit(gen, f"核对失败（{type(exc).__name__}）：{exc}")


class ParseController(QObject):
    started = Signal(int)
    progress = Signal(int, int)
    resultReady = Signal(object)
    resultDiscarded = Signal(int)
    failed = Signal(int, str)
    cancelled = Signal(int)

    def __init__(self, parent=None, *, analyzer=None) -> None:
        super().__init__(parent)
        self._analyzer = analyzer or analyze_request
        self._generation = 0
        self._active_cancel: threading.Event | None = None
        self._active_generation = 0
        self._threads: list[_ParseThread] = []

    @property
    def generation(self) -> int:
        return self._generation

    def active(self) -> bool:
        return (self._active_cancel is not None
                and not self._active_cancel.is_set())

    def _begin(self, request_factory) -> int:
        self._generation += 1
        gen = self._generation
        if self._active_cancel is not None:
            self._active_cancel.set()
        cancel_event = threading.Event()
        self._active_cancel = cancel_event
        self._active_generation = gen
        request = request_factory(gen)
        thread = _ParseThread(self._analyzer, request, cancel_event, self)
        thread.progressed.connect(self._on_worker_progress)
        thread.done.connect(self._on_worker_done)
        thread.failed.connect(self._on_worker_failed)
        thread.wasCancelled.connect(self._on_worker_cancelled)
        thread.finished.connect(self._on_thread_finished)
        self._threads.append(thread)
        thread.start()
        self.started.emit(gen)
        return gen

    def start(self, request: ParseRequest) -> int:
        return self._begin(lambda gen: ParseRequest(
            gen, request.kind, request.name, path=request.path,
            data=request.data, text=request.text))

    def start_file(self, path: str) -> int:
        name = os.path.basename(path)
        return self._begin(lambda gen: ParseRequest(gen, "file", name, path=path))

    def start_bytes(self, data: bytes, name: str) -> int:
        return self._begin(lambda gen: ParseRequest(gen, "bytes", name, data=data))

    def start_text(self, text: str, name: str = "粘贴日志") -> int:
        return self._begin(lambda gen: ParseRequest(gen, "text", name, text=text))

    def cancel(self) -> None:
        if self._active_cancel is None or self._active_cancel.is_set():
            return
        gen = self._active_generation
        self._active_cancel.set()
        self._generation += 1
        self._active_cancel = None
        self.cancelled.emit(gen)

    def _on_thread_finished(self) -> None:
        sender = self.sender()
        if sender in self._threads:
            self._threads.remove(sender)
        if isinstance(sender, QThread) and not getattr(sender, "_msgcheck_reaped", False):
            sender._msgcheck_reaped = True
            sender.deleteLater()

    def _on_worker_progress(self, gen: int, pct: int) -> None:
        if gen == self._generation:
            self.progress.emit(gen, pct)

    def _on_worker_done(self, gen: int, result) -> None:
        if (gen == self._generation and self._active_cancel is not None
                and not self._active_cancel.is_set()):
            self._active_cancel = None
            self.resultReady.emit(result)
        else:
            self.resultDiscarded.emit(gen)

    def _on_worker_failed(self, gen: int, msg: str) -> None:
        if (gen == self._generation
                and not (self._active_cancel and self._active_cancel.is_set())):
            self._active_cancel = None
            self.failed.emit(gen, msg)
        else:
            self.resultDiscarded.emit(gen)

    def _on_worker_cancelled(self, gen: int) -> None:
        self.resultDiscarded.emit(gen)

    def _reap_finished(self) -> None:
        for thread in [t for t in self._threads if t.isFinished()]:
            self._threads.remove(thread)
            if not getattr(thread, "_msgcheck_reaped", False):
                thread._msgcheck_reaped = True
                thread.deleteLater()

    def wait_for_idle(self, timeout_ms: int = 10000) -> bool:
        if QThread.currentThread() in self._threads:
            return False
        deadline = time.monotonic() + max(0, timeout_ms) / 1000.0
        while self._threads:
            QCoreApplication.processEvents()
            self._reap_finished()
            if not self._threads:
                break
            if not any(t.isRunning() for t in self._threads):
                # All worker threads have returned; let their finished()
                # notifications be delivered once more and finish.
                QCoreApplication.processEvents()
                self._reap_finished()
                if not self._threads:
                    break
            if timeout_ms <= 0:
                return False
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.002)
        return True
