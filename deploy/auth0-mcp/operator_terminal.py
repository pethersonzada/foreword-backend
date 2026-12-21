"""Sandboxed diagnostic terminal for the Foreword owner.

Runs caller-provided argv ONLY in a transient, non-root systemd unit.
This module deliberately cannot modify host authorization, sign APKs,
administer PostgreSQL as postgres, or execute privileged commands.
Those actions stay in the independently installed, reviewed broker.
"""
import hashlib
import os
import pathlib
import re
import secrets
import selectors
import signal
import subprocess
import time

SAFE_ROOTS=("/usr/bin/","/usr/sbin/","/bin/","/sbin/")
BLOCKED=("sudo","su","runuser","pkexec","setpriv","nsenter","unshare","mount","umount",
         "systemd-run","systemctl","loginctl","machinectl","chroot","newuidmap",
         "newgidmap","docker","podman","ctr","crictl","iptables","nft",
         "apt","apt-get","dpkg","dpkg-deb","passwd","chpasswd")
# The arbitrary diagnostic process cannot see secrets, live application state,
# persistent data, authentication policy, signing keys or backup contents.
HIDDEN=("/etc","/root","/home","/var/lib","/var/backups",
        "/opt/avc-auth0-mcp","/opt/ai-video-creator","/opt/avc-render",
        "/run/avc-admin-broker.sock","/run/credentials")
ENV={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LANG":"C.UTF-8"}
MAX_ARGS=24
MAX_ARG_SIZE=2048
MAX_TOTAL=8192
MAX_OUTPUT=16384
TIMEOUT=40

def validate_argv(argv):
    if not isinstance(argv,list) or not 1<=len(argv)<=MAX_ARGS or any(
            type(a) is not str or not a or len(a.encode("utf-8"))>MAX_ARG_SIZE
            or re.search(r"[\x00-\x1f\x7f]",a) for a in argv):
        raise ValueError("invalid argv")
    if sum(len(a.encode("utf-8")) for a in argv)>MAX_TOTAL:
        raise ValueError("argv too large")
    first=pathlib.Path(argv[0])
    if not first.is_absolute() or not any(str(first).startswith(p) for p in SAFE_ROOTS):
        raise ValueError("executable outside system directories")
    if first.name in BLOCKED:
        raise ValueError("privileged launcher forbidden")
    # Lexical validation prevents /usr/bin/../../root/secret and writable
    # replacement executable paths. A symlink may resolve only within system bins.
    if ".." in first.parts:
        raise ValueError("parent traversal")
    resolved=first.resolve(strict=True)
    if not resolved.is_file() or not any(str(resolved).startswith(p) for p in SAFE_ROOTS):
        raise ValueError("invalid executable")
    st=resolved.stat()
    if st.st_uid!=0 or st.st_mode&0o022 or not os.access(resolved,os.X_OK):
        raise ValueError("executable not trusted")
    if resolved.name in BLOCKED:
        raise ValueError("privileged launcher forbidden")
    return list(argv)

def unit_args(argv,unit):
    if not re.fullmatch(r"foreword-diag-[a-f0-9]{16}",unit):
        raise ValueError("unit name")
    props=[
        "DynamicUser=yes","NoNewPrivileges=yes","PrivateTmp=yes","PrivateNetwork=yes",
        "ProtectSystem=strict","ProtectHome=yes","ProtectProc=invisible",
        "ProtectKernelTunables=yes","ProtectKernelModules=yes",
        "ProtectControlGroups=yes","ProtectClock=yes","PrivateDevices=yes",
        "RestrictSUIDSGID=yes","RestrictNamespaces=yes","LockPersonality=yes",
        "MemoryMax=134217728","TasksMax=16","CPUQuota=50%",
        "RuntimeMaxSec=30s","UMask=0077","CapabilityBoundingSet=",
        "AmbientCapabilities=","IPAddressDeny=any",
    ]
    for path in HIDDEN:
        try:
            present=pathlib.Path(path).exists()
        except (OSError,PermissionError):
            present=False
        if present:
            props.append("InaccessiblePaths="+path)
    command=["/usr/bin/systemd-run","--quiet","--wait","--collect","--pipe",
             "--unit="+unit]
    for prop in props:
        command.extend(("--property",prop))
    command.extend(("--",*argv))
    return command

def redact(text):
    # Defense in depth: sandbox hides secrets; output filtering avoids
    # inadvertently returning authentication-looking material.
    text=re.sub(r"(?i)Bearer\s+[A-Za-z0-9._~+/-]{12,}","Bearer [REDACTED]",text)
    text=re.sub(r"(?im)^(.*(?:token|password|secret|api[_-]?key|private[_-]?key)\s*[=:]).*$",
                r"\1[REDACTED]",text)
    text=re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                "[REDACTED PRIVATE KEY]",text,flags=re.S)
    return text[:MAX_OUTPUT]

def bounded_capture(command):
    """Never buffer an untrusted subprocess's unbounded stdout in the broker."""
    p=subprocess.Popen(command,cwd="/",env=ENV,stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                       start_new_session=True)
    output=bytearray()
    deadline=time.monotonic()+TIMEOUT
    selector=selectors.DefaultSelector()
    selector.register(p.stdout,selectors.EVENT_READ)
    try:
        while selector.get_map():
            if time.monotonic()>=deadline:
                raise TimeoutError("terminal timeout")
            for key,_ in selector.select(timeout=min(.25,max(.01,deadline-time.monotonic()))):
                block=os.read(key.fileobj.fileno(),4096)
                if not block:
                    selector.unregister(key.fileobj)
                    break
                if len(output)+len(block)>MAX_OUTPUT:
                    raise RuntimeError("terminal output exceeded safe limit")
                output.extend(block)
        return subprocess.CompletedProcess(command,p.wait(timeout=2),bytes(output))
    finally:
        selector.close()
        if p.poll() is None:
            try:os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            p.wait(timeout=2)
        p.stdout.close()

def execute(argv,run=None):
    safe=validate_argv(argv)
    unit="foreword-diag-"+secrets.token_hex(8)
    command=unit_args(safe,unit)
    # A hostile process cannot become a background host daemon: its transient
    # cgroup is limited by TasksMax and RuntimeMaxSec.
    if run is None:
        proc=bounded_capture(command)
    else:
        proc=run(command,cwd="/",env=ENV,stdin=subprocess.DEVNULL,
                 stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                 timeout=TIMEOUT,check=False)
    raw=proc.stdout or b""
    if len(raw)>1024*1024:
        raise RuntimeError("terminal output exceeded safe limit")
    output=redact(raw.decode("utf-8","replace"))
    return {"unit":unit,"argv_sha256":hashlib.sha256(
        "\x00".join(safe).encode()).hexdigest(),"exit_code":proc.returncode,
        "output":output,"truncated":len(raw)>MAX_OUTPUT,
        "sandbox":"dynamic-uid/no-new-privileges/readonly/private-network",
        "privileged":False}
