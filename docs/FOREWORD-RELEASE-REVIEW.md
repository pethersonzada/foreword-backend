# Foreword release review

## Android
- Candidate 37, 0.1.5-native, com.petherson.avc. Build 50714563651, artifact 17401891850, ZIP SHA256 ca14a65a379ef1e2664fc5806ffc9452c3e2ee7b79e516ca81a10429c0cbbe03.
- Upgrade CI 50715283004 uses a disposable certificate. Original signer must be verified on the authorized host.
- The frontend owner-foreword37.py imports owner-native33.py. Verify both hashes from the pinned revision in a root-owned directory before execution. Run --prepare first. --publish requires a separate local confirmation.
- Preparation creates and closes a temporary account session. Existing session count is checked. The signing key and password remain local.
- Rollback restores only the experimental manifest after a detectable failure. Abrupt power loss requires inspection of the durable recovery record before retrying.

## Privileged MCP
- PR 10 contains a sealed installer and disposable test evidence. Production installation requires independent privileged review of the exact manifest, root broker, recovery guard, original signing certificate, filesystem permissions and rollback.
- The live adapter cannot update the root broker or grant OAuth permissions. publish_android has no provisioned manifest. No privilege expansion via adapter updates.
- Verify live backup restoration and service limits before installation. Keep existing service identities and signing key.

## Origins and OAuth
- This change adds the exact Foreword origin when the legacy origin is configured. No wildcard is permitted.
- Google redirect URI is currently fixed to the legacy domain. Register the new callback with the OAuth provider before supporting it. Bind the chosen exact redirect URI to each OAuth transaction and validate state, nonce and PKCE. Retain legacy callback until old clients migrate.
- Test account sign-in, project creation and persistence with an authorized test account after deployment. Remove legacy routing only after compatibility validation.
