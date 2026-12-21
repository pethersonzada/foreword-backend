"""Read-only Foreword host inventory. Never installs, starts workers, or renders."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess

from render_capacity import ENGINE_HEADROOM, HOST_RESERVE, MIB

APT_CACHE = "/usr/bin/apt-cache"
APT_GET = "/usr/bin/apt-get"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
PACKAGE = re.compile(r"^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?$")
VERSION = re.compile(r"^[A-Za-z0-9.+:~\-]+$")


def memory(path):
    fields = {}
    for line in path.read_text().splitlines():
        words = line.split()
        if words and words[0] in ("MemAvailable:", "MemTotal:", "SwapFree:", "SwapTotal:"):
            if len(words) != 3 or words[2] != "kB" or not words[1].isdigit() or words[0] in fields:
                raise ValueError("invalid memory metric")
            fields[words[0]] = int(words[1]) * 1024
    if len(fields) != 4:
        raise ValueError("incomplete memory metrics")
    return fields


def command(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=20, env=ENV,
                          cwd="/", stdin=subprocess.DEVNULL).stdout


def apt_plan(run=command):
    # Local APT metadata only; no apt update, root access, or network calls.
    policy = run(APT_CACHE, "policy", "ffmpeg")
    candidates = re.findall(r"^\s*Candidate:\s*(\S+)\s*$", policy, re.M)
    if len(candidates) != 1 or not VERSION.fullmatch(candidates[0]) or candidates[0] == "(none)":
        raise ValueError("ffmpeg candidate unavailable")
    candidate = candidates[0]
    simulation = run(APT_GET, "-s", "--no-install-recommends", "install", f"ffmpeg={candidate}")
    plan = {}
    for line in simulation.splitlines():
        if line.startswith(("Remv ", "Purg ")):
            raise ValueError("removal requested")
        if line.startswith("Inst "):
            # Debian APT emits [old-version] on upgrades/downgrades. Reject them.
            match = re.match(r"^Inst (\S+) \((\S+) ", line)
            if not match:
                raise ValueError("upgrade or unknown package operation")
            name, version = match.groups()
            if not PACKAGE.fullmatch(name) or not VERSION.fullmatch(version) or name in plan:
                raise ValueError("invalid package plan")
            plan[name] = version
    summary = re.findall(r"^(\d+) upgraded, (\d+) newly installed, (\d+) to remove and \d+ not upgraded\.$", simulation, re.M)
    if len(summary) != 1 or tuple(map(int, summary[0])) != (0, len(plan), 0):
        raise ValueError("simulation summary mismatch")
    if plan.get("ffmpeg") != candidate:
        raise ValueError("ffmpeg install not confirmed")
    return {"candidate": candidate, "new_packages": dict(sorted(plan.items())),
            "requires_review": True}


def inspect(proc=Path("/proc/meminfo"), disk=Path("/"), find=shutil.which, run=command):
    data = memory(proc)
    ffmpeg, ffprobe = find("ffmpeg", path=ENV["PATH"]), find("ffprobe", path=ENV["PATH"])
    available = data["MemAvailable:"]
    result = {
        "host_total_mib": data["MemTotal:"] // MIB,
        "host_available_mib": available // MIB,
        "swap_free_mib": data["SwapFree:"] // MIB,
        "swap_total_mib": data["SwapTotal:"] // MIB,
        "disk_free_mib": shutil.disk_usage(disk).free // MIB,
        "ffmpeg_present": bool(ffmpeg), "ffprobe_present": bool(ffprobe),
        "full_atelier_host_floor_mib": (ENGINE_HEADROOM + HOST_RESERVE) // MIB,
        # A host pass is not a worker cgroup pass. Never admit or start a job here.
        "full_atelier_host_floor_met": available >= ENGINE_HEADROOM + HOST_RESERVE,
        "worker_admitted": False,
        "audio_visual_qualified": False,
    }
    if not ffmpeg and not ffprobe:
        try:
            result["ffmpeg_apt_plan"] = apt_plan(run)
        except (OSError, ValueError, subprocess.SubprocessError):
            result["ffmpeg_apt_plan"] = None
    elif not (ffmpeg and ffprobe):
        result["ffmpeg_apt_plan"] = None
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.parse_args()
    try:
        print(json.dumps(inspect(), sort_keys=True))
    except (OSError, ValueError):
        print(json.dumps({"worker_admitted": False, "audio_visual_qualified": False,
                          "error": "host_inventory_unavailable"}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
