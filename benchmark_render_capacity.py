"""Synthetic FFmpeg-stage benchmark, NOT an Atelier or AI video qualification.

Runs serial controlled 720p and 1080p H.264/AAC fixture encodes and invokes the
same independent verifier.  Generates no user data; requires FFmpeg/FFprobe.
Peak RSS is per-process from wait4, not combined PSS/cgroup memory.
Run on an approved isolated test environment, never unattended on production.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import resource

from render_media import verify_media


def measured(command, timeout):
    # Wrapper process allows RUSAGE_CHILDREN to be measured per stage.
    start = time.monotonic()
    subprocess.run(command,check=True,timeout=timeout)
    return {"elapsed_s":round(time.monotonic()-start,3),
            "child_peak_rss_mib":round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss/1024,1)}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--seconds",type=int,choices=range(1,16),default=10)
    p.add_argument("--verify-profile",choices=("economy-720","cinema-1080"))
    p.add_argument("--verify-output",type=Path)
    p.add_argument("--encode-only",action="store_true")
    p.add_argument("--encode-output",type=Path)
    p.add_argument("--encode-size",choices=("720x1280","1080x1920"))
    a=p.parse_args()
    if a.verify_profile and a.verify_output:
        begin=time.monotonic()
        info=verify_media(a.verify_output,a.verify_profile,a.seconds*30,1)
        print(json.dumps({"elapsed_s":round(time.monotonic()-begin,3),
            "child_peak_rss_mib":round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss/1024,1),
            "media":info}))
        return
    if a.encode_only:
        if not a.encode_output or not a.encode_size:
            p.error("encode fixture requires output and size")
        if a.encode_output.exists():
            p.error("fixture refuses overwrite")
        encode=["ffmpeg","-nostdin","-v","error","-filter_threads","1","-threads","1",
                "-f","lavfi","-i",f"testsrc2=s={a.encode_size}:r=30",
                "-f","lavfi","-i","sine=frequency=440:sample_rate=48000",
                "-t",str(a.seconds),"-c:v","libx264","-preset","ultrafast",
                "-pix_fmt","yuv420p","-threads:v","1","-c:a","aac",
                "-threads:a","1","-n",str(a.encode_output)]
        print(json.dumps(measured(encode,120)))
        return
    with tempfile.TemporaryDirectory(prefix="foreword-ffmpeg-benchmark-") as temp:
        root=Path(temp)
        for profile,size in (("economy-720","720x1280"),("cinema-1080","1080x1920")):
            path=root/(profile+".mp4")
            args=[sys.executable,__file__,"--seconds",str(a.seconds)]
            enc=json.loads(subprocess.check_output(args+["--encode-only","--encode-output",str(path),
                                                       "--encode-size",size],timeout=130,text=True))
            path.with_suffix(".srt").write_text("1\n00:00:00,000 --> 00:00:00,500\nFixture.\n")
            verify=json.loads(subprocess.check_output(args+["--verify-profile",profile,"--verify-output",str(path)],
                                                    timeout=360,text=True))
            print(json.dumps({"synthetic_only":True,"profile":profile,"bytes":path.stat().st_size,
                              "encode":enc,"verify":verify}),flush=True)

if __name__=="__main__":main()
