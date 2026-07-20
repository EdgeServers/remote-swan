---
name: project-afrimoney-deployment
description: "remotSwan repo moved to a private remote; the live peer tunnel has phase 1 up and phase 2 still failing on traffic selectors"
metadata:
  node_type: memory
  type: project
---

**Remotes (changed 2026-07-20):** `origin` is now `git@github.com:EdgeServers/remote-swan.git`
(private). The old public repo `edge-servers/remotSwan` is kept as remote `public-old` and was
made private by the user. History was rewritten with `filter-branch` to scrub real peer
addresses out of `test/psk.pl` and `test/sauptime.pl`; a pre-rewrite backup bundle was left in
the session scratchpad and is now gone. `test/nodata.pl` guards against recurrence and stores
the scrubbed terms REVERSED so the guard is not itself a file containing them.

Residual exposure the user chose not to chase: those values were public before the rewrite and
remain fetchable by SHA on the old repo until GitHub GCs. Treat the peer's gateway address and
internal hosts as disclosed. See [[project-secrets-acl-reveal]].

**Live tunnel state at end of 2026-07-20** (production is an EC2 box, NOT this dev machine —
the module is symlinked at `/usr/share/webmin/remotswan` -> this checkout on the DEV box only):

- Phase 1 **established** — `%any` local address, explicit IDs both sides, PSK, NAT-T on 4500,
  proposal `aes256-sha512-ecp521`.
- Phase 2 **not up**: `TS_UNACCEPTABLE`. The peer proposes local
  `172.31.31.40/32, 172.31.34.61/32` === remote four `/32`s in `10.28.99.0/24`; the config had a
  single mistyped local `/32` and only one of the four remote hosts. Fix is to set Phase 2 local
  and remote networks to exactly what the peer proposes, plus ESP proposals
  `aes256-sha512-ecp521` (the peer sends a KE payload, so PFS is on). Not yet applied.

**Never verified in a browser** across this whole session: the add/remove traffic-selector-pair
buttons, the PSK lock, and the uptime column. Tests cover the render and the round-trip; nothing
covers the theme's JavaScript actually firing on click.
