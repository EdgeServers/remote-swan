# remotSwan — deployable Webmin module

`remotswan-2.0.wbm.gz` is the installable Webmin module package.

## Install

Webmin UI: **Webmin Configuration → Webmin Modules → Install Module → From uploaded file**,
upload `remotswan-2.0.wbm.gz`.

Command line:
```
/usr/share/webmin/install-module.pl --acl root remotswan-2.0.wbm.gz
```

Then open **Networking → remotSwan IPsec VPN**.

Requires Webmin ≥ 2.651 and StrongSwan 5.9+ (`strongswan-swanctl` + `charon-systemd`, or the
legacy `strongswan` stack). Full documentation, debugging, and a manual-command reference are
in the module's own `README.md` and its built-in help.
