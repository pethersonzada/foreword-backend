"""Run only on an explicitly approved host, never automatically on API startup."""
import argparse
import fcntl
import logging
from pathlib import Path
import threading
import time
from atelier_renderer import AtelierRenderer
from render_worker import Ledger
from render_capacity import CapacityGuard, CapacityError

log = logging.getLogger("avc.render")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--checkout", required=True)
    parser.add_argument("--assets", required=True)
    parser.add_argument("--python", required=True)
    parser.add_argument("--node", default="/usr/bin/node")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.stat().st_mode & 0o077:
        raise RuntimeError("Render directory must be private")
    capacity = CapacityGuard(root)
    adapter = AtelierRenderer(args.checkout, args.assets, args.python, args.node, capacity=capacity)
    store = Ledger(root)
    marker = root / "worker.ready"
    with (root / "worker.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        marker.unlink(missing_ok=True)
        store.recover()
        stop = threading.Event()
        def heartbeat():
            previous = None
            while not stop.is_set():
                try:
                    capacity.require()
                    reason = None
                    marker.touch(mode=0o600)
                except CapacityError as exc:
                    reason = exc.code
                    marker.unlink(missing_ok=True)
                if reason != previous:
                    log.warning("render admission=%s", reason or "ready")
                    previous = reason
                stop.wait(5)
        thread = threading.Thread(target=heartbeat, daemon=True)
        thread.start()
        try:
            while True:
                # Admission failure never claims a task or consumes an attempt.
                try:
                    capacity.require()
                except CapacityError:
                    marker.unlink(missing_ok=True)
                    time.sleep(5)
                    continue
                if store.run_one(adapter, admit=capacity.require) is None:
                    time.sleep(1)
        finally:
            stop.set()
            thread.join()
            marker.unlink(missing_ok=True)

if __name__ == "__main__":
    main()
