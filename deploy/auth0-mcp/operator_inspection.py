"""Root broker metadata-only inspection for Foreword paths.

No file content reads, no symlink traversal, and no caller-selectable
arbitrary root prefix. Secrets, credentials and signing material are excluded.
"""
import os
from pathlib import Path
import re
import stat

ROOTS=(
    "/opt/avc-auth0-mcp",
    "/opt/ai-video-creator",
    "/opt/avc-render",
    "/etc/systemd/system",
    "/etc/caddy",
    "/etc/avc-auth0-mcp/reviewed",
    "/srv/avc-android-updates",
    "/srv/.avc-android-publish.lock",
    "/run/lock/ai-video-ops.lock",
    "/var/lib/foreword-prepared",
    "/var/lib/ai-video-creator",
    "/var/lib/avc-admin-control",
    "/var/lib/avc-render",
    "/var/backups/ai-video-creator",
    "/var/backups/avc-auth0-mcp",
)
DENY=re.compile(
    r"(?i)(?:^|[/._-])(?:secrets?|credentials?|tokens?|passwords?|passphrases?|private|"
    r"keystore|android-signing|avc-owner|auth0-owner|\.ssh|\.aws)(?:$|[/._-])"
)
DENY_SUFFIX={".p12",".pfx",".pem",".key",".env"}
MAX_ENTRIES=60

def valid_path(raw):
    if type(raw) is not str or not 1<len(raw)<=260 or "\x00" in raw:
        raise ValueError("path")
    p=Path(raw)
    if not p.is_absolute() or ".." in p.parts or "//" in raw:
        raise ValueError("path")
    if not any(p==Path(root) or Path(root) in p.parents for root in ROOTS):
        raise ValueError("outside Foreword")
    if DENY.search(raw) or any(part.startswith(".") and part not in (".avc-android-publish.lock",) for part in p.parts[1:]):
        raise ValueError("sensitive path")
    if p.suffix.lower() in DENY_SUFFIX:
        raise ValueError("sensitive file")
    return p

def inspect(raw,list_entries=False):
    if type(list_entries) is not bool:
        raise ValueError("list flag")
    p=valid_path(raw)
    # Reject symlinks in every path element without resolving them.
    for parent in reversed((p,*p.parents)):
        try:s=parent.lstat()
        except FileNotFoundError:
            return {"path":str(p),"exists":False}
        if stat.S_ISLNK(s.st_mode):
            raise ValueError("symlink path")
    st=p.lstat()
    kind=("directory" if stat.S_ISDIR(st.st_mode) else
          "file" if stat.S_ISREG(st.st_mode) else "other")
    result={"path":str(p),"exists":True,"type":kind,"uid":st.st_uid,
            "gid":st.st_gid,"mode":oct(stat.S_IMODE(st.st_mode)),
            "links":st.st_nlink,"bytes":st.st_size}
    if list_entries:
        if kind!="directory":raise ValueError("not directory")
        entries=[]
        # Do not recursively traverse; omit secret names even as metadata.
        with os.scandir(p) as d:
            for idx,e in enumerate(d):
                if idx>=256:raise ValueError("too many directory entries")
                try:valid_path(str(p/e.name))
                except ValueError:continue
                if e.is_symlink():continue
                entries.append(e.name)
                if len(entries)>MAX_ENTRIES:raise ValueError("too many entries")
        result["entries"]=sorted(entries)
    return result
