"""Exact browser origins and origin-bound Google OAuth callback migration."""
import hashlib
import re

LEGACY_ORIGIN = "https://ai-video-creator-pearl.vercel.app"
FOREWORD_ORIGIN = "https://foreword.vercel.app"
LEGACY_REDIRECT = LEGACY_ORIGIN + "/oauth-google.html"
FOREWORD_REDIRECT = FOREWORD_ORIGIN + "/oauth-google.html"


def app_origins(config: str) -> list[str]:
    # Never turn CORS into a wildcard; keep explicit legacy and native origins.
    origins = list(dict.fromkeys(o for o in config.split() if o != "*"))
    if LEGACY_ORIGIN in origins and FOREWORD_ORIGIN not in origins:
        origins.append(FOREWORD_ORIGIN)
    return origins


def google_redirect(origin: str | None, legacy: str, foreword: str) -> str:
    """Opt in to the new callback only after registering it with Google.

    Native/legacy callers continue using the existing redirect. New-origin
    callers must never fall back to the legacy origin: their browser proof
    is stored in sessionStorage on the Foreword origin.
    """
    if legacy != LEGACY_REDIRECT:
        raise ValueError("Legacy redirect not configured")
    if origin == FOREWORD_ORIGIN:
        if foreword != FOREWORD_REDIRECT:
            raise ValueError("Foreword redirect not configured")
        return FOREWORD_REDIRECT
    return LEGACY_REDIRECT


def oauth_state_digest(state: str, redirect: str) -> bytes:
    """Bind one-use state to its exact callback without a schema migration.

    Legacy digest stays byte-for-byte compatible with pending transactions
    created by the old release. A distinct domain-separated digest is used
    for the new callback. Canonical token_urlsafe(32) syntax prevents legacy
    inputs from being crafted as the new hash preimage.
    """
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", state):
        raise ValueError("Invalid state")
    if redirect == LEGACY_REDIRECT:
        return hashlib.sha256(state.encode("ascii")).digest()
    if redirect == FOREWORD_REDIRECT:
        return hashlib.sha256(
            b"foreword-google-state-v1\0" + redirect.encode("ascii") + b"\0" + state.encode("ascii")
        ).digest()
    raise ValueError("Unknown redirect")
