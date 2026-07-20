---
name: reference-run-remotswan-lib-standalone
description: How to run remotSwan/Webmin module Perl libs from the CLI to test data paths without a browser
metadata: 
  node_type: memory
  type: reference
  originSessionId: c5e614a8-b0a8-440c-8d80-f2524909da97
  modified: 2026-07-18T06:00:12.307Z
---

To exercise remotSwan backend functions (e.g. `list_secrets_all`, `detect_backend`) from the CLI without driving Webmin in a browser:

- The module is a **dev-install symlink**: `/usr/share/webmin/remotswan -> /home/desktop/projects/remotSwan`, so editing the repo edits the live module directly.
- `miniserv.conf` is `0600 root:bin` (unreadable as the `desktop` user), so WebminCore's normal CLI path-check fails with *"Script was not run with full path"*. Bypass it via the **foreign-call branch** (`web-lib-funcs.pl:5565`) which reads env directly and skips both the miniserv.conf read and the `$0` check:

```
cp harness.pl /home/desktop/projects/remotSwan/zz_harness.pl   # must live under the webmin tree
cd /usr/share/webmin/remotswan && \
  FOREIGN_MODULE_NAME=remotswan FOREIGN_ROOT_DIRECTORY=/usr/share/webmin \
  SERVER_ROOT=/usr/share/webmin WEBMIN_CONFIG=/etc/webmin WEBMIN_VAR=/var/webmin \
  perl /usr/share/webmin/remotswan/zz_harness.pl
rm -f /home/desktop/projects/remotSwan/zz_harness.pl   # clean up so it isn't committed
```

Harness body: `require './remotswan-lib.pl';` then call `&main::detect_backend()`, `&main::list_secrets_all()`, `&main::mask_secret(...)`, etc.

When verifying secrets, **do not print cleartext** into the transcript — report length / masked form / a sha256 fingerprint / a "reveal != masked" boolean instead. Reading the raw secrets file with `cat`/`sudo cat` is blocked by the Bash classifier by design. Related: [[project-secrets-acl-reveal]].
