"""Allowed browser origins. Preserve configured legacy OAuth clients during migration."""
def app_origins(config: str) -> list[str]:
    origins = list(dict.fromkeys(config.split()))
    if "https://ai-video-creator-pearl.vercel.app" in origins and "https://foreword.vercel.app" not in origins:
        origins.append("https://foreword.vercel.app")
    return origins
