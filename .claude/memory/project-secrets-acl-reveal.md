---
name: project-secrets-acl-reveal
description: "remotSwan defaultacl secrets=2 is a confirmed deliberate decision (grants cleartext PSK reveal); tests pin it, reveal still unverified against a real PSK"
metadata: 
  node_type: memory
  type: project
  originSessionId: c5e614a8-b0a8-440c-8d80-f2524909da97
  modified: 2026-07-20T06:01:27.548Z
---

The remotSwan Secrets/pre-shared-keys menu was invisible even to Unix root because the module's `defaultacl` shipped `secrets=0` (deliberate: editing tunnels shouldn't auto-grant reading every PSK). No per-user `.acl` files exist in `/etc/webmin/remotswan/`, so every user fell back to that default.

**Gating logic:** the whole Options section (Secrets, Certs, raw config) is inside `if ($backend)` at `index.cgi:152`; the Secrets icon additionally needs `$access{'secrets'}` at `index.cgi:157`. The reveal-cleartext link needs `secrets == 2` (`list_secrets.cgi:35`). Backend detection here resolves to `swanctl` (charon-systemd running).

**Fix shipped (pushed to `github.com:edge-servers/remotSwan.git` main):**
- `5e29f26` — `defaultacl` bumped `secrets=0` → `secrets=2`
- `83e9f90` — rebuilt `dist/remotswan-1.0.wbm.gz` (via `make-dist.sh`) so the package matches; verified the archive contains `secrets=2`

**CONFIRMED (2026-07-20):** the user was asked directly whether `secrets=2` is what they want, given it lets any user with module access but no per-user ACL — root included — reveal PSKs in cleartext. Answer: "secrets=2 is fine, keep it." So this is a settled decision, not an inference from a commit message. Do not propose reverting it to 0 or 1.

`test/secrets.pl` now pins **every** value in `defaultacl` (not just three) and carries the reasoning in a comment; `test/acl.pl` checks the fallback reaches `%access` and defers the rationale there. Both were failing against `secrets=0` until `7215b39`. Mutating any pinned ACL value now trips a test — verified for `secrets`, `raw` and `pools`.

**PENDING (2026-07-18):** user will deploy on a live server. The reveal feature was NOT verified against a real PSK because the dev box has **0 secrets configured** (`list_secrets_all()` returns empty; swanctl.conf secrets section is commented-out sample). On the live server, verify reveal end-to-end: create/have a real PSK, confirm the Secrets page shows masked value + a Reveal link that yields the true cleartext. See [[reference-run-remotswan-lib-standalone]] for testing the data path without a browser. Writing a PSK touches `/etc/swanctl/conf.d/remotswan.conf` (0600 root) and needs root.
