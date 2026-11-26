from __future__ import annotations
import asyncio, logging
from enum import StrEnum
from typing import Any

log = logging.getLogger("ntm.core")

class BranchState(StrEnum):
    REGISTERED = "registered"
    INITIALIZED = "initialized"
    RUNNING = "running"
    STOPPED = "stopped"
    FAILED = "failed"

class Branch:
    """Base class for independently managed NTM subsystems."""
    name = "unnamed"
    version = "0.1.0"
    release_details = "الإصدار الأول من واجهة الفرع الأساسية."
    dependencies: tuple[str, ...] = ()
    async def initialize(self, core: "NTM") -> None: pass
    async def start(self) -> None: pass
    async def stop(self) -> None: pass
    async def health(self) -> dict[str, Any]: return {"ok": True}

class NTM:
    version = "0.1.0"
    release_details = "الإصدار الأول من نواة إدارة الفروع ودورة حياتها."

    def __init__(self, *, logger: logging.Logger | None = None):
        self.logger = logger or log
        self._branches: dict[str, Branch] = {}
        self._states: dict[str, BranchState] = {}
        self._lock = asyncio.Lock()
        self._started = False

    def versions(self) -> dict[str, Any]:
        """Return version and release details for the core and registered branches."""
        branches = {
            name: {
                "version": branch.version,
                "details": branch.release_details,
            }
            for name, branch in self._branches.items()
        }
        return {
            "core": {"version": self.version, "details": self.release_details},
            "branches": branches,
        }

    def register(self, branch: Branch) -> None:
        name = branch.name.strip().lower()
        if not name or name in self._branches: raise ValueError(f"Invalid or duplicate branch: {name!r}")
        self._branches[name] = branch
        self._states[name] = BranchState.REGISTERED

    async def initialize(self, selected: list[str] | None = None) -> None:
        names = selected or list(self._branches)
        for name in names:
            if name not in self._branches: raise KeyError(f"Unknown branch: {name}")
            missing = [d for d in self._branches[name].dependencies if d not in self._branches or self._states[d] not in (BranchState.INITIALIZED, BranchState.RUNNING)]
            if missing: raise RuntimeError(f"Branch {name} missing dependencies: {missing}")
            try:
                await self._branches[name].initialize(self)
                self._states[name] = BranchState.INITIALIZED
            except Exception:
                self._states[name] = BranchState.FAILED
                self.logger.exception("Branch initialization failed: %s", name)
                raise

    async def start(self, selected: list[str] | None = None) -> None:
        async with self._lock:
            names = selected or list(self._branches)
            if not all(self._states.get(n) == BranchState.INITIALIZED for n in names):
                await self.initialize(names)
            started = []
            try:
                for name in names:
                    await self._branches[name].start()
                    self._states[name] = BranchState.RUNNING
                    started.append(name)
                self._started = True
            except Exception:
                self._states[name] = BranchState.FAILED
                for prior in reversed(started):
                    try: await self._branches[prior].stop()
                    except Exception: self.logger.exception("Rollback failed: %s", prior)
                    self._states[prior] = BranchState.STOPPED
                raise

    async def stop(self) -> None:
        async with self._lock:
            for name in reversed(list(self._branches)):
                if self._states[name] == BranchState.RUNNING:
                    try:
                        await self._branches[name].stop()
                        self._states[name] = BranchState.STOPPED
                    except Exception:
                        self._states[name] = BranchState.FAILED
                        self.logger.exception("Branch stop failed: %s", name)
            self._started = False

    async def unload(self, name: str) -> None:
        if name not in self._branches: raise KeyError(name)
        if any(name in b.dependencies and self._states[k] == BranchState.RUNNING for k,b in self._branches.items()):
            raise RuntimeError("Cannot unload a branch required by a running branch")
        if self._states[name] == BranchState.RUNNING: await self._branches[name].stop()
        del self._branches[name]; del self._states[name]

    async def status(self) -> dict[str, Any]:
        result = {}
        for name, branch in self._branches.items():
            try: health = await branch.health()
            except Exception as exc: health = {"ok": False, "error": type(exc).__name__}
            result[name] = {"state": self._states[name].value, "health": health}
        return {"running": self._started, "branches": result}
