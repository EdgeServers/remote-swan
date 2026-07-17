# remotSwan — Phase 0 recon notes

Ground truth gathered by inspection on Ubuntu 22.04.5 / StrongSwan 5.9.5-2ubuntu2.7.
**Everything here is verified against `dpkg -c`, the shipped unit files, `strongswan.conf(5)`,
and the on-disk `/etc/strongswan.d` corpus — not inferred.**

---

## 1. Package → unit ownership (settles the Ubuntu unit trap)

Confirmed by `dpkg -c` on the downloaded `.deb`s:

| Package | Ships | Installed here? |
|---|---|---|
| `charon-systemd` | **`/lib/systemd/system/strongswan.service`**, `/usr/sbin/charon-systemd`, `/etc/strongswan.d/charon-systemd.conf` | **No** |
| `strongswan-swanctl` | `/usr/sbin/swanctl`, the whole `/etc/swanctl/**` tree, `/etc/swanctl/swanctl.conf` — **no systemd unit at all** | **No** |
| `strongswan-starter` | **`/lib/systemd/system/strongswan-starter.service`** + **`ipsec.service` → `strongswan-starter.service` symlink**, `/usr/sbin/ipsec`, `/etc/ipsec.conf`, `/etc/ipsec.secrets`, `/etc/ipsec.d/**` | **Yes, active** |

### The exact unit bodies

```ini
# strongswan.service  (from charon-systemd)
[Unit]
Description=strongSwan IPsec IKEv1/IKEv2 daemon using swanctl
After=network-online.target
[Service]
Type=notify
ExecStart=/usr/sbin/charon-systemd
ExecStartPost=/usr/sbin/swanctl --load-all --noprompt
ExecReload=/usr/sbin/swanctl --reload
ExecReload=/usr/sbin/swanctl --load-all --noprompt
Restart=on-abnormal
[Install]
WantedBy=multi-user.target
Alias=strongswan-swanctl.service        # <-- NEW: a FOURTH name
```

```ini
# strongswan-starter.service
[Unit]
Description=strongSwan IPsec IKEv1/IKEv2 daemon using ipsec.conf
After=network-online.target
[Service]
ExecStart=/usr/sbin/ipsec start --nofork
ExecReload=/usr/sbin/ipsec reload
Restart=on-abnormal
[Install]
WantedBy=multi-user.target
```

### Findings that change the plan

1. **`Conflicts=` is absent from BOTH units — confirmed by grep.** The "both stacks fight each
   other" risk is real and unmitigated by packaging. Detection must be loud. ✅ plan was right.

2. **NEW — there is a fourth unit name: `strongswan-swanctl.service`**, declared as
   `Alias=` on `strongswan.service`. The plan's candidate list had only four names and *missed
   this one*. `find_unit_by_exec()` must scan **five** candidates:
   `strongswan.service`, `strongswan-swanctl.service`, `strongswan-starter.service`,
   `ipsec.service`, `charon-systemd.service` — and dedupe via `systemctl show -p Names`.

3. **Both detection regexes are confirmed verbatim** against real `ExecStart` values:
   - swanctl → `qr/charon-systemd/` matches `ExecStart=/usr/sbin/charon-systemd` ✅
   - stroke → `qr{/ipsec\s+start}` matches `ExecStart=/usr/sbin/ipsec start --nofork` ✅

4. `strongswan.service` already runs `swanctl --load-all --noprompt` in `ExecStartPost` and
   `ExecReload`. So on the swanctl backend, `systemctl reload` **is** a valid `apply_config()`
   — but calling `swanctl --load-all` directly is still preferable (better error surface).

---

## 2. swanctl.conf / strongswan.conf grammar — AUTHORITATIVE

`swanctl.conf(5)` explicitly defers to `strongswan.conf(5)`:

> "For a description of the basic file syntax, including how to reference sections or split the
> configuration in multiple files by including other files, refer to **strongswan.conf(5)**."

**This confirms the plan's key bet: `/etc/strongswan.conf` + `/etc/strongswan.d/**` are a valid,
free, on-disk test corpus for the swanctl parser.** ✅

### The grammar, per `strongswan.conf(5)` SYNTAX

```
settings := (section|keyvalue)*
section  := name { settings }
keyvalue := key = value\n
```

- **Values must be terminated by a newline.** Value runs to EOL.
- Comments via `#`.
- **Indentation is optional; tabs or spaces.**
- Section names and keys may contain **any printable character EXCEPT**:
  ```
  . , : { } = " # \n \t space
  ```

### ⚠️ THREE CORRECTIONS TO THE APPROVED PLAN

**Correction 1 — the name char class in the plan is wrong in both directions.**

The plan specified `NAME = [A-Za-z0-9_.\-]+`. That is:
- **Wrongly permissive**: it allows `.`, which the spec *forbids* in a name. `.` is the
  **path separator** in references (`absname := name[.name]*`), not a name character.
- **Wrongly restrictive**: it rejects legal name characters like `/ @ * + %` and every other
  printable outside `[A-Za-z0-9_-]`.

  **Correct form is a negated class:**
  ```perl
  qr/[^.,:{}="#\s]+/     # \s covers space, \t, \n
  ```

**Correction 2 — swanctl DOES have inheritance. The plan said it does not.**

The plan's fidelity table asserted *"`also=` / `conn %default` inheritance — textual,
**stroke-only, no swanctl equivalent**"* and *"`conn %default` has no swanctl analogue"*.
**Both are false.** `strongswan.conf(5)` documents a first-class reference syntax:

```
section    := name : references { settings }
references := absname[, absname]*
absname    := name[.name]*
```

Real documented example:
```
connections {
     conn-a : conn-defaults, eap-defaults {
          children {
               child-a : child-defaults { }
          }
     }
     conn-c : connections.conn-a {  }   # transitive: inherits what conn-a inherits
}
```

Semantics that matter for the canonical model:
- Referenced sections' key/values **and subsections** are inherited by absolute name.
- Values may be **overridden**; an **empty assignment clears** a value back to its default.
- **Order matters**: inherited settings follow those defined in the current section; with
  multiple references, enumerated **left to right**. (Load-bearing for auth rounds when
  `round` is not used.)
- References are resolved **dynamically at runtime** — forward references and references into
  other included files are legal. **So the parser must not try to resolve them statically.**
- Inclusion level cannot be limited; inherited subsections cannot be cleared/removed.

  **Impact:** the parser must accept `name : ref1, ref2 {` as a section header, and the node
  needs a `refs => [..]` field. The `inherited` bucket in the canonical model is **not**
  stroke-only — it applies to both backends. This makes the `inherited` design *more*
  valuable, not less: it's now the shared representation for `also=` and `:` alike.
  **Same rule as before, now doubly important: never write expanded values back.**

**Correction 3 — backslash line-continuation appears to be a phantom feature.**

The plan specified *"`\` at EOL continues the line"*. `strongswan.conf(5)` documents no such
thing — the grammar says `keyvalue := key = value\n` and "values must be terminated by a
newline". `grep '\\$'` across the entire `/etc/strongswan.d` corpus and the shipped
`swanctl.conf` finds **zero** instances.

  **Do not implement continuation on the strength of the plan.** Treat it as unverified;
  if a real config turns up needing it, add it then. (Deferred, not refuted — the flex/bison
  parser in strongSwan source may accept it undocumented. Not worth guessing at.)

### Corpus reality-check (what's actually out there)

| Feature | In corpus? | Note |
|---|---|---|
| Section names with `-` | **YES** — `bypass-lan`, `eap-mschapv2`, `fips-prf`, `kernel-netlink`, `socket-default`, `xauth-generic` | **Confirms dovecot's `[a-z0-9_]+` regex would fail on real files.** ✅ plan was right to reject dovecot. |
| `include` nested inside a block | **YES** — `/etc/strongswan.conf` has `include strongswan.d/charon/*.conf` at depth 2, inside `charon { plugins { … } }` | Confirms include-at-any-depth. |
| Tab indentation | YES | `/etc/strongswan.conf` uses tabs. |
| Inline `}` (uncommented) | **NO** | Only in comments. Still handle defensively. |
| `\` continuation | **NO** | See Correction 3. |
| `#` inside a quoted value | **NO** | Adversarial-fixture territory, not corpus. |
| `${var}` substitution | Only in **comments** (`${sysconfdir}/ipsec.secrets`, `${piddir}/charon.ctl`) | Reinforces: **keep values verbatim, never expand.** dovecot's `$var` rewriting would corrupt these. ✅ plan was right. |

### `/etc/strongswan.conf` in full — the canonical shape

```
# strongswan.conf - strongSwan configuration file
#
# Refer to the strongswan.conf(5) manpage for details
#
# Configuration changes should be made in the included files

charon {
→   load_modular = yes
→   plugins {
→   →   include strongswan.d/charon/*.conf
→   }
}

include strongswan.d/*.conf
```

### Include semantics (confirmed)

- Relative paths are resolved against **the directory of the file containing the include**.
- Shell wildcards per `sh(1)`. Nesting allowed.
- **"Sections loaded from included files extend previously loaded sections; already existing
  values are replaced."** — merge, not replace-whole-section.
- **"Settings are added relative to the section the include statement is in."**

---

## 3. Time formats (`swanctl.conf(5)`)

Seconds by default; suffixes `s` / `m` / `h` / `d`. Relevant to the lifetime-semantics risk —
the canonical model stores swanctl semantics, so it must accept and preserve these suffixes
rather than normalising to raw seconds (normalising would produce spurious diffs).

---

## 4. Shipped `/etc/swanctl/swanctl.conf` — 569 lines, all comments

The stock file is 569 lines of which exactly **one** is live: `include conf.d/*.conf`.
It's a documentation file. Two consequences:

1. It is an **excellent adversarial round-trip fixture** — a comment-density worst case. A
   naive regenerate-the-file writer would obliterate 568 lines. Add it to the Phase 3 corpus.
2. New tunnels should default to landing in `/etc/swanctl/conf.d/*.conf`, since that's what
   the shipped config actually wires up — **not** appended to `swanctl.conf` itself.
   (Plan said "unless a `conf.d` add-file is configured"; the packaging says conf.d should be
   the *default*, cf. dovecot's `get_add_config_file()`.)

---

## 5. Net effect on the plan

- Unit detection: **+1 candidate name** (`strongswan-swanctl.service`); both regexes confirmed.
- Parser: **name char class must be a negated class**, not an allow-list.
- Parser: **must support `name : ref1, ref2 {` section references** — a feature the plan
  explicitly (and wrongly) said didn't exist. Node gains `refs => [..]`.
- Parser: **drop `\` continuation** until proven necessary.
- Canonical model: `inherited` is **backend-neutral**, not stroke-only.
- Default write target for new swanctl tunnels: **`conf.d/`**, not `swanctl.conf`.
- The `/etc/strongswan.d` corpus bet is **validated** by swanctl.conf(5) deferring to
  strongswan.conf(5) for syntax.

---

## 6. AppArmor confines swanctl to /etc/swanctl/** (found in Phase 4)

`/etc/apparmor.d/usr.sbin.swanctl` (shipped by strongswan-swanctl) restricts the binary to
reading:

```
/etc/strongswan.conf   r,
/etc/strongswan.d/     r,
/etc/strongswan.d/**   r,
/etc/swanctl/**        r,
/usr/sbin/swanctl      r,
```

There is a matching profile for charon-systemd. Verified from the kernel audit log --
`swanctl --load-conns --file /tmp/...` run **as root** is still refused:

```
apparmor="DENIED" operation="open" profile="/usr/sbin/swanctl"
name="/tmp/sw-confd/remotswan.conf" requested_mask="r" denied_mask="r" fsuid=0
```

Note `fsuid=0`: being root does not help, and the error swanctl prints is the misleading
"failed to open config file" -- it looks like a permissions or typo problem, and nothing
points at AppArmor unless you read the audit log.

**Consequences for remotSwan:**

* `swanctl_addfile` defaults to `/etc/swanctl/conf.d/remotswan.conf`, which is inside the
  allowed tree. Good.
* But it is a user-editable module setting. Pointed anywhere outside `/etc/swanctl/`, the
  module would write the file successfully, report success, and charon would silently
  never load it -- the worst kind of failure. **Validate it in config.info / at save time
  and refuse a path outside `$config{'swanctl_dir'}`.** (TODO, Phase 8.)
* Any Phase 9 netns testing that points STRONGSWAN_CONF or a swanctl config root at /tmp
  will hit this. Either put test configs under /etc/swanctl/, or set the profile to
  complain mode for the test run (`aa-complain /usr/sbin/swanctl`).

---

## 7. End-to-end validation against charon (Phase 4/5 gate)

A tunnel created through `save_tunnel.cgi` on the swanctl backend, written to
`/etc/swanctl/conf.d/remotswan.conf`, loaded by charon's OWN parser and read back:

```
$ swanctl --load-conns
loaded connection 'hq-branch'
successfully loaded 1 connections, 0 unloaded

$ swanctl --list-conns
hq-branch: IKEv2, no reauthentication, rekeying every 14400s
  local:  192.0.2.1        remote: 198.51.100.5
  local pre-shared key authentication:   id: hq.example.com
  remote pre-shared key authentication:  id: branch.example.com
  hq-branch: TUNNEL, rekeying every 3600s
    local:  10.1.0.0/16    remote: 10.2.0.0/16
```

Everything round-trips: `version = 2` → IKEv2, `rekey_time = 4h` → 14400s (charon's own
arithmetic confirming the duration handling), both auth rounds, both traffic selectors.
The child's "rekeying every 3600s" is charon's default, correctly left unset by the UI.

This matters because every other test in the suite has my parser checking my writer, which
is circular. This is the first evidence that what remotSwan emits is what strongSwan reads.

Note: charon displays IDs without the leading `@` (`hq.example.com`, not
`@hq.example.com`). That is display normalisation -- `@` only means "this is an FQDN
identity, do not resolve it" -- and the file still holds the `@` form. Not a fidelity bug.

---

## 8. Phase 9: a remotSwan config carried real encrypted traffic

Two network namespaces, a veth pair, a real charon in each, and configuration written by
remotSwan's own `create_swanctl_tunnel` / `create_swanctl_secret` -- not by hand.

```
moon: lo 10.1.0.1/24 -- veth 10.0.0.1  ==IKEv2==  10.0.0.2 veth -- lo 10.2.0.1/24 :sun
```

Result:

```
net-net: #1, ESTABLISHED, IKEv2, 7044f9f004cedb17_i* 89501adae560aae3_r
  local  'moon.example.org' @ 10.0.0.1[4500]
  remote 'sun.example.org' @ 10.0.0.2[4500]
  AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048
  net-net: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128

3 packets transmitted, 3 received, 0% packet loss
anti-replay context: seq 0x0, oseq 0x3
lifetime current:  252(bytes), 3(packets)
```

The ESP counters are the point. A successful ping only proves reachability; `oseq 0x3` and
3 encrypted packets prove those packets went THROUGH the tunnel rather than around it. The
test also asserts 10.2.0.1 is UNREACHABLE before the tunnel exists -- without that, the
ping could have succeeded for the wrong reason and the whole test would be worthless.

Two environment problems were solved without weakening anything:

* **AppArmor** confines swanctl to `/etc/swanctl/**`. Instead of unloading the profile,
  each namespace's config lives in `/etc/netns/<ns>/`, which `ip netns exec` bind-mounts
  over `/etc` -- so the daemons read the real, permitted `/etc/swanctl` path.
* **The vici socket is a filesystem path**, so two charons collide on `/run/charon.vici`
  whatever their network namespace, and swanctl's profile permits that exact path only.
  Each namespace gets a private tmpfs on `/run` inside the mount namespace `ip netns exec`
  already creates.

Run it with `sudo bash test/netns-tunnel.sh`; `... clean` tears everything down.

---

## 9. The VPN-form mapping, verified against charon

`help/vpnform.html` documents how a filled-in S2S VPN request form maps onto this module's
fields. Those claims are not from reading the spec -- `test/netns-tunnel.sh` was run with a
real form's algorithms (`RSWAN_IKE`/`RSWAN_ESP`/`RSWAN_REKEY` exist for exactly this), and
charon reported back:

```
net-net: IKEv2, no reauthentication, rekeying every 86400s
  AES_CBC-256/HMAC_SHA2_512_256/PRF_HMAC_SHA2_512/ECP_521
  established 0s ago, rekeying in 83032s
  net-net: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_512_256
    installed 0s ago, rekeying in 3266s, expires in 3960s

3 packets transmitted, 3 received, 0% packet loss
ESP counters moved: 6 packets / 504 bytes encrypted (oseq 0x3)
```

Each documented claim, and what proves it:

| Claim in the help page | Evidence |
|---|---|
| DH **Group 21** &rarr; `ecp521` | charon negotiated **`ECP_521`** |
| **SHA512** &rarr; `sha512` | charon negotiated **`HMAC_SHA2_512_256`** / `PRF_HMAC_SHA2_512` |
| **AES256** &rarr; `aes256` | charon negotiated **`AES_CBC-256`** |
| **No PFS** = omit the group from `esp_proposals` | IKE line carries `ECP_521`; the **ESP line carries no group at all** |
| The form's "Lifetime" is the **rekey** point | `rekey_time = 24h` &rarr; "rekeying every 86400s" |
| Leaving "Delete after" on Default rekeys **early**, ahead of the peer's hard expiry | "rekeying in **83032**s" against 86400 -- jitter subtracts |
| StrongSwan sets the hard limit to rekey x 1.1 | child rekey 3600s &rarr; "expires in **3960**s" |

The proposals were written by remotSwan's own writers, so this also re-proves the swanctl
writer end to end with a second, quite different algorithm set.

**Caveat, so the table is not read as more than it is:** the run set only the IKE rekey.
The child's 3600s is charon's *default*, which happens to equal the form's Phase 2
lifetime -- so the child rekey matched by coincidence, not because the test set it.
