"""Read-only, fail-closed Linux admission gate for the existing full Atelier engine.

The limits are conservative engineering floors, not capacity certification.  The
measured FP32 Kokoro/Chromium process group has previously reached ~1.8 GiB.
Do not lower these floors or count swap as RAM.  A different low-memory adapter
requires its own measured and independently reviewed resource envelope.
"""
from dataclasses import dataclass
from pathlib import Path
import argparse
import json
import shutil

MIB = 1024 * 1024
# Require a dedicated cgroup with this amount of resident memory available
# *after* the idle worker is loaded, plus host capacity for API/DB availability.
ENGINE_HEADROOM = 2304 * MIB
HOST_RESERVE = 256 * MIB
ACTIVE_CGROUP_RESERVE = 128 * MIB
START_DISK = 2 * 1024 * MIB
ACTIVE_DISK = 512 * MIB
MAX_SWAP_CAP = 256 * MIB
MAX_SWAP_USE = 128 * MIB


class CapacityError(RuntimeError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class CapacitySnapshot:
    host_available: int
    cgroup_available: int
    cgroup_swap_cap: int
    cgroup_swap_used: int
    disk_available: int

    def reason(self, *, active=False):
        host_floor = HOST_RESERVE if active else HOST_RESERVE + ENGINE_HEADROOM
        group_floor = ACTIVE_CGROUP_RESERVE if active else ENGINE_HEADROOM
        disk_floor = ACTIVE_DISK if active else START_DISK
        if self.host_available < host_floor:
            return "render_host_memory"
        if self.cgroup_available < group_floor:
            return "render_cgroup_memory"
        if self.cgroup_swap_cap > MAX_SWAP_CAP or self.cgroup_swap_used > MAX_SWAP_USE:
            return "render_swap_pressure"
        if self.disk_available < disk_floor:
            return "render_disk_capacity"
        return None


class CapacityGuard:
    def __init__(self, root, *, proc=Path("/proc"), cgroups=Path("/sys/fs/cgroup")):
        self.root = Path(root)
        self.proc = Path(proc)
        self.cgroups = Path(cgroups)

    @staticmethod
    def _number(path, *, allow_max=False):
        raw = path.read_text().strip()
        if allow_max and raw == "max":
            return None
        if not raw.isascii() or not raw.isdecimal():
            raise ValueError("capacity metric")
        return int(raw)

    def snapshot(self):
        try:
            host = [line.split() for line in (self.proc / "meminfo").read_text().splitlines()
                    if line.startswith("MemAvailable:")]
            if len(host) != 1 or len(host[0]) != 3 or host[0][2] != "kB" or not host[0][1].isdecimal():
                raise ValueError("MemAvailable")
            host_available = int(host[0][1]) * 1024
            # cgroup v2 only; unknown / unbounded cgroups must not admit a job.
            unified = [line[3:] for line in (self.proc / "self/cgroup").read_text().splitlines()
                       if line.startswith("0::")]
            if len(unified) != 1 or not unified[0].startswith("/") or ".." in Path(unified[0]).parts:
                raise ValueError("cgroup path")
            mount = self.cgroups.resolve(strict=True)
            group = (mount / unified[0].lstrip("/")).resolve(strict=True)
            if not group.is_relative_to(mount):
                raise ValueError("cgroup path escape")
            # Require a finite limit on the worker itself, then enforce tighter
            # ancestor limits if any (e.g. a system.slice or delegated cgroup).
            own_limit = self._number(group / "memory.max", allow_max=True)
            swap_cap = self._number(group / "memory.swap.max", allow_max=True)
            if own_limit is None or swap_cap is None:
                raise ValueError("unbounded worker memory")
            swap_used = self._number(group / "memory.swap.current")
            headroom = own_limit - self._number(group / "memory.current")
            for parent in group.parents:
                if not parent.is_relative_to(mount):
                    break
                # At the cgroup v2 root, memory controller files may be absent.
                if parent == mount and not (parent / "memory.max").exists():
                    break
                limit = self._number(parent / "memory.max", allow_max=True)
                if limit is not None:
                    headroom = min(headroom, limit - self._number(parent / "memory.current"))
            return CapacitySnapshot(host_available, max(0, headroom), swap_cap,
                                    swap_used, shutil.disk_usage(self.root).free)
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise CapacityError("render_capacity_unknown") from None

    def require(self, *, active=False):
        reason = self.snapshot().reason(active=active)
        if reason:
            raise CapacityError(reason)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    args = parser.parse_args()
    try:
        guard = CapacityGuard(args.root)
        capacity = guard.snapshot()
        reason = capacity.reason()
        print(json.dumps({"admitted": reason is None, "reason": reason,
                          "host_available_mib": capacity.host_available // MIB,
                          "cgroup_available_mib": capacity.cgroup_available // MIB,
                          "cgroup_swap_used_mib": capacity.cgroup_swap_used // MIB,
                          "disk_available_mib": capacity.disk_available // MIB}))
        return 0 if reason is None else 1
    except CapacityError as exc:
        print(json.dumps({"admitted": False, "reason": exc.code}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
