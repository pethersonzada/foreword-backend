# Foreword privileged gateway: independent security review request

**Status: REQUESTED, NOT APPROVED.** This is a review handoff, not a self-issued sign-off. No reviewer has approved the privileged change, no Oracle root installation has run, and `SEALED=False` is intentionally retained.

## Immutable evidence (2026-12-21)

- Baseline production: `mcp_update_status` read from the actual Foreword Oracle, including SHA-256 hashes for `broker.py`, `admin_tools.py`, `policy.py` and release files. Existing MCP remains unprivileged with `NoNewPrivileges=yes`; only the existing broker socket is privileged.
- Root installer: `deploy/auth0-mcp/install-complement.py`, with pinned `REV`, `PATCH_REV` and `GATEWAY_REV`, repository identity checks, CI provenance, per-file SHA-256 manifest and root-owned backup journal. The exact installer bytes, and each component in the final PR commit, require re-verification before sealing.
- Passed before the additional inspector: full CI [50794931436](https://github.com/pethersonzada/foreword-backend/actions/runs/50794931436), 71 matching files, 17 root installer/recovery fixture tests, 5 Oracle lock/permissions fixtures, 125 MCP regressions.
- Immutable operator asset CI [50795428214](https://github.com/pethersonzada/foreword-backend/actions/runs/50795428214): 16 terminal and metadata inspection tests.
- Integrated CI [50795614764](https://github.com/pethersonzada/foreword-backend/actions/runs/50795614764): 73 matching files, 17 installation/recovery fixtures, 5 root filesystem fixtures, 131 MCP regressions. These are **disposable-runner** results, not a live Oracle installation.

## Privilege and data boundaries

1. The HTTP MCP adapter retains Auth0 JWT audience, issuer, authorized owner, registered client and per-tool scope checks. The root broker re-verifies the token. OAuth policy is not writable by the MCP.
2. `terminal_run` accepts bounded argv but always executes with `DynamicUser`, private network, read-only system paths, inaccessible credential/data directories, empty Linux capabilities, NoNewPrivileges, limits for CPU/RAM/tasks/time, streaming 16 KiB stdout cap. It cannot run elevated commands or change the authorization policy.
3. `inspect_path` is **metadata only**, with lexical path allowlist, secret-name exclusions, symlink rejection and bounded one-level directory listings. It must never return file contents or authentication material.
4. All 14 root reviewed roles operate through root-owned immutable payload/units, independent broker authorization, exact pinned parameters and 300-second one-use owner confirmation. `publish_android` promotes only a previously signed, hash-bound APK and never reads the signing key or password.
5. The installation journal must be durable before service/drop-in mutations. Recovery requires an immutable original file backup, refuses third-party edits and must not revert a committed update. The boot guard and rollback logic must be reviewed together.
6. The unchanged Android application identity is `com.petherson.avc`; the permanent public certificate fingerprint is `4d19237bb263147a7d252cb0d8e64e0c28dd621d1f899e29b2315726901016a2`. The signing keystore is never copied into the publisher service or exported to ChatGPT.
7. No BeVans project, service, path, database, token, plugin action or repository is within the Foreword operation targets.

## Six advertised roles without reviewed manifests

- `backend_release`: **legacy route already exists** as `deploy_backend` with reviewed immutable source selection, backup and rollback. A second root role is redundant until migration of the legacy route is independently approved.
- `backend_revert`: **legacy route already exists** as `rollback_backend`. Maintain original rollback safety and authorization.
- `restore_production`: **withheld**. Requires an authenticated backup catalog, decryption and integrity checks, isolated production-equivalent rehearsal, verified DB/schema grants, clear data-loss window, signed immutable restore plan, explicit one-use owner approval and a separate offline recovery path. A generic terminal restore is prohibited.
- `publish_web`: **separate Vercel plugin route exists**. Use Vercel's deployment/alias/promotion/rollback authorization and audit; do not grant Oracle root permission for web promotion.
- `caddy_apply`: **withheld** until a restricted Foreword-only route schema, independent config validation, atomic rollback timer, and tests proving the MCP OAuth route and existing TLS policy cannot be weakened. Caller-supplied arbitrary Caddyfile is prohibited.
- `firewall_apply`: **withheld** until an out-of-band console recovery path, tested timed rollback, closed port/CIDR change schema and explicit owner approval are available. Arbitrary iptables/nft/ufw via the MCP is prohibited.

The first two and Vercel are operationally covered by existing connectors. The remaining three are deliberate unprovisioned high-risk capabilities; they cannot be called or silently enabled by `terminal_run`.

## Independent reviewer acceptance checklist

- [ ] Inspect the diff from PR #10 and confirm no source or policy self-update path allows the MCP to elevate itself.
- [ ] Independently verify SHA-256 of every installed payload, systemd unit and recovery file against the exact immutably pinned commit and GitHub CI provenance.
- [ ] Reproduce owner/scope denial, replay rejection, expired one-use approval, cross-role approval refusal, unexpected manifest, path traversal, symlink, hardlink, arbitrary-root-command, secret disclosure and concurrent-lock rejection.
- [ ] Validate every root-owned on-host directory and file mode, including `/srv/.avc-android-publish.lock` root:avc-android-publish 0660 and `/run/lock/ai-video-ops.lock` root:root 0644.
- [ ] Test power loss/SIGKILL before journal, during guard installation, after service stop, during file replacement, after service start and after commit. Recover twice without changing existing data.
- [ ] Confirm `policy.py`, OAuth issuer/client/owner, systemd broker socket boundary, Caddy entry points, signing key and PostgreSQL production data remain unchanged.
- [ ] Test rollback from an interrupted installation on the **actual Foreword VM** and confirm the authenticated connector returns the expected health and new tool contracts.
- [ ] Confirm stable Android channel and original signing fingerprint remain unchanged during APK37 publication.
- [ ] Approve or request changes explicitly in the GitHub PR. The author and passing CI cannot substitute for independent approval.

## Release criteria

Do not change `SEALED=False` or run the root installer until **all** review items are signed off and final manifest validation is successful on an immutable revision. An authorized one-time local install must abort before mutation on any unexpected baseline; after installation it must verify service/role inventory, token scope boundaries, recovery state, and expose exact completed results. APK37 publication remains a separate explicit, one-use operation after signing candidate verification.
