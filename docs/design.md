# PK95 AD – Design

## Goal

A Windows-style Active Directory for the PK95 LXC: one Samba AD DC (Samba 4.22, Debian trixie) in a Docker
container that PK95 Core starts with `network_mode: host` in an unprivileged Proxmox LXC (Docker with
nesting). Everything is managed through the Core module `ad` over the JSON API in `docs/api.md`.

v1 scope: one DC that provisions a new domain. Not in v1: joining an existing domain as an additional DC,
creating DNS zones, fine-grained password policies, GPO security filtering/WMI filters, an own web UI.

## Language: Python with the Samba bindings

The admin API is a small Python 3 program (stdlib only: `http.server`, `threading`, `json`) that uses the
Python bindings Samba ships (`python3-samba`):

- `samba.samdb.SamDB` opens `sam.ldb` directly as system, the way `samba-tool -H …/sam.ldb` does. No LDAP
  bind, no stored administrator password, no `ldapi` privilege question, and password resets work without
  an encrypted LDAP connection.
- Samba's own NDR types are available: `security.descriptor`, `dnsp.DnssrvRpcRecord` for DNS records,
  `samba.ntacls` for SYSVOL ACLs. `samba-tool` itself is Python on top of the same modules.
- The Go alternative (like pk95dns) would talk LDAP over `ldapi` and shell out to `samba-tool` for passwords,
  DNS, GPOs and ACLs – every call starts a Python interpreter (~1 s) and its text output would have to be
  parsed. That is slower and more fragile than calling the same functions in-process.

`ldb` handles are not thread-safe: all directory access goes through one `SamDB` connection behind a lock.
That is fine for an admin API. `ldb` locks per operation, so the running `samba` daemon and the API share
the database safely (exactly like `samba-tool` while Samba runs).

Processes in the container: `tini` (PID 1) → `python3 -m pk95ad` → children `samba --foreground` and
`chronyd` (signed NTP for Windows time sync). The API supervises both.

## Network (host network in the LXC)

| Port | Service | Note |
|---|---|---|
| 8389/tcp | Admin API | free next to Core 8080, DNS 8053, Proxy 8090, Uptime 3001 |
| 5300/udp+tcp | Samba DNS | `dns port = 5300`, because PK95 DNS owns 53 |
| 88/udp+tcp | Kerberos | |
| 123/udp | NTP (chrony) | signed NTP via `ntp_signd` for domain members |
| 135/tcp | RPC endpoint mapper | |
| 137–138/udp, 139/tcp | NetBIOS | |
| 389/udp+tcp, 636/tcp | LDAP, LDAPS | |
| 445/tcp | SMB (SYSVOL, NETLOGON) | |
| 464/udp+tcp | kpasswd | |
| 3268–3269/tcp | Global Catalog | |
| 49152–49200/tcp | RPC dynamic range | `rpc server dynamic port range` (default would be 49152–65535) |

`interfaces = lo <host_ip>` with `bind interfaces only = yes`: with host network Samba would otherwise also
bind to (and register in DNS!) the Docker bridge addresses (`172.17.0.1`, …), and clients would get
unreachable DC addresses.

### DNS

Samba's internal DNS (`--dns-backend=SAMBA_INTERNAL`) serves the zones `<realm>` (DomainDnsZones) and
`_msdcs.<realm>` (ForestDnsZones) on port 5300 (`dns port`, a Samba option since 4.x that exists to put
another DNS server in front of Samba; 4.22 has it). Clients keep using PK95 DNS on port 53. PK95 DNS needs one
conditional forwarding rule:

```json
{ "domain": "ad.example.com", "upstream": "127.0.0.1:5300" }
```

That covers `_msdcs.ad.example.com` too, because PK95 DNS uses the longest matching suffix. `127.0.0.1` is a
private address, so the rule is allowed with `encrypted_only`. The Core module should add the rule after
setup (Core manages both apps); the API answers `dns_port` in `/api/domain` for that.

Samba's `dns forwarder` points to `127.0.0.1` (PK95 DNS) by default. No loop: Samba answers its own zones
itself and only forwards other names; PK95 DNS only forwards the realm to Samba.

The DC's own name: on every start the app writes `<host_ip> <hostname>.<realm> <hostname>` into the container's
`/etc/hosts` (one line marked `# pk95ad`), so Samba's tools on the DC resolve it without DNS on port 53. Tools
that look up a DC through SRV records (`samba-tool gpo …` without `-H`) still need the realm forwarded by
PK95 DNS; the app itself never calls them (GPOs are written in-process), manual calls should pass
`-H ldap://127.0.0.1`.

### DNS of the DC itself (1.1.1)

With host network the container gets a copy of the LXC's `/etc/resolv.conf` – usually the router, which does not
know the AD zone. `samba_dnsupdate` (run by Samba every few minutes) looks up each record the DC needs through that
resolver (`/etc/resolv.conf`, always port 53), gets NXDOMAIN, and calls `samba-tool dns add` for every record,
which fails with `WERR_DNS_ERROR_RECORD_ALREADY_EXISTS` because the records are there. Its exit code is the number
of failed records (`sys.exit(error_count)`), hence `Failed DNS update with exit code 29` / `110` in Samba's log –
the same cause, counted per run.

The app therefore points the container's resolver at PK95 DNS, the same way a Windows DC uses itself as DNS
server: on every start and every 30 s it sends an SOA query for the realm to `127.0.0.1:53`; once PK95 DNS answers
it (the conditional forwarding rule exists), `/etc/resolv.conf` becomes `nameserver 127.0.0.1`, then up to two of
the LXC's nameservers as fallback, `search <realm> <old search domains>`, `options timeout:2 attempts:2`. The
original lines are kept as `# pk95ad-original:` comments, so rewriting never loses them (Docker gives the
container its own copy, written in place). As long as nothing on `127.0.0.1:53` answers the zone the file stays
untouched and `GET /api/domain` → `resolver` explains why.

Why not only `samba_dnsupdate`: it can be pointed at another resolv.conf (`RESOLV_CONF`), but a resolv.conf has no
port, so it could not ask Samba on 5300 directly either – it would need PK95 DNS on 53 as well. Kerberos and
Samba's own tools on the DC also resolve through `/etc/resolv.conf`, so one system-wide answer is simpler.

Known limit: Windows clients send dynamic DNS updates to port 53 of the SOA server (the DC), i.e. to PK95 DNS,
which does not forward `UPDATE`. Client A/PTR records therefore do not register themselves; add them with
`/api/dns/…` when needed (AD logon does not need them). The DC's own records are created by the provisioning;
`dns update command = samba_dnsupdate --use-samba-tool` refreshes them over RPC instead of `nsupdate` to port 53.

## Unprivileged LXC and NT ACLs

Samba stores Windows ACLs (SYSVOL, NETLOGON, GPO folders) in an extended attribute, by default
`security.NTACL`. Writing `security.*` attributes needs `CAP_SYS_ADMIN` in the initial user namespace, which an
unprivileged LXC never has (and Docker containers do not have by default either). PK95 AD therefore sets

```ini
acl_xattr:security_acl_name = user.NTACL
```

in `[global]` – also during `samba-tool domain provision` (`--option`), so the SYSVOL ACLs that provisioning
sets already go to `user.NTACL`. `samba-tool ntacl sysvolreset` and `ntacl get` read the same option from `smb.conf`
(they go through the VFS). **Not usable:** `samba-tool ntacl sysvolcheck` reads `security.NTACL` directly and ignores
the option; it always fails with `No data available` (ENODATA). To check the ACLs use `samba-tool gpo aclcheck -H
ldap://127.0.0.1 -U Administrator` or `samba-tool ntacl get --as-sddl <path>`.

Assumptions (checked by provisioning; a failure ends in `state: failed` with a German message):

1. The filesystem under the `samba` volume supports `user.*` xattrs and POSIX ACLs. True for ext4 and for
   ZFS datasets with `acltype=posixacl` (Proxmox creates container subvolumes with it) and for the Docker
   volumes inside them (plain directories, not overlayfs).
2. `user.NTACL` is readable and writable by the file owner and root inside the container. The
   `vfs_acl_xattr` module hides the attribute from SMB clients (Samba ≥ 4.15), so Windows clients cannot
   overwrite it through the share; only local access in the container can. Nobody but the app has that.
3. Samba runs as root inside the container (no file capabilities in an unprivileged LXC).

CI provisions a domain inside a Docker container with `userns-remap` (no `CAP_SYS_ADMIN` and only 65536 IDs, like
the LXC; `security.*` fails there as
well) and checks `getfattr -n user.NTACL` on SYSVOL, `samba-tool ntacl get`, `samba-tool gpo aclcheck` and SMB access
to SYSVOL/NETLOGON. A real domain join
needs the LXC and a Windows client.

## Time (1.4.0)

The DC's clock is the Proxmox host's clock: `chronyd -x` in the unprivileged LXC can never set it. The NTP servers
in the settings (`ntp_servers`, default `de.pool.ntp.org`) are only a reference: chrony measures the host clock
against them, `GET /api/time` reports the offset, and the dashboard warns from 1 s on (error from 120 s; Kerberos
tolerates 5 minutes). Domain members keep getting signed NTP from chronyd – with `-x` chrony serves its estimate of
true time (host clock plus measured correction) while a source is selected, otherwise the host clock at stratum 10.
Samba's Kerberos uses the uncorrected host clock, which is why a wrong host clock must be fixed on the host.
Changing the servers rewrites `/etc/chrony/pk95ad.conf` and restarts only chronyd.

## Unix IDs (unprivileged LXC)

The LXC maps only 65536 IDs (`/proc/self/uid_map`: `0 100000 65536`), so inside it only the IDs 0–65535
exist and a `chown` to a higher ID fails with `EINVAL`. Samba gives every SID that touches the file system
(well-known groups such as SYSTEM or Authenticated Users, users opening SMB shares, …) a Unix ID from the
range in `idmap.ldb` (`CN=CONFIG`: `lowerBound`/`upperBound`), by default 3000000–4000000, and chowns SYSVOL
files to it. In the LXC that made provisioning abort with `PANIC: Security context active token stack
underflow` (in `set_nt_acl → chown_if_needed`).

| Range | Used for |
|---|---|
| 0–9999 | system accounts and Samba's fixed mappings (Administrator → root 0, Domain Users → users 100) |
| 10000–19999 | RFC2307 `uidNumber`/`gidNumber` set by hand (NIS attributes; `msSFU30MaxUidNumber` starts at 10000). PK95 AD sets none. |
| 20000–59999 | Samba's automatic IDs (`idmap.ldb`) |
| 60000–65535 | left free (Debian reserve, `nobody` = 65534, the fixed mapping of Guest) |

The image patches `/usr/share/samba/setup/idmap_init.ldif` (from which provisioning creates `idmap.ldb`) to
20000–59999; the build fails if the patch does not apply. Setup refuses to run with an unpatched file and checks
`idmap.ldb` after provisioning. `GET /api/domain` → `idmap` reports the range, the next ID and problems (a domain
provisioned with 1.0.0 outside the LXC, `uidNumber`s outside 10000–19999, range nearly used up). Samba's C
allocator reads only these bounds (`source4/winbind/idmap.c`), so `sysvolreset`, new GPOs and scripts and smbd
mapping a user without `uidNumber` all stay in the range; CI checks that under `userns-remap` (65536 IDs like
the LXC). A new setup after a failed one removes `idmap.ldb` with everything else under `/var/lib/samba`.

## Files and volumes

| Volume | Path | Content |
|---|---|---|
| `samba` | `/var/lib/samba` | `private/` (sam.ldb, secrets, krb5.conf), `sysvol/` (GPOs, NETLOGON), `ntp_signd/` |
| `config` | `/etc/samba` | `smb.conf`, generated by the app from its settings |
| `data` | `/var/lib/pk95ad` | `settings.json` (realm, names, IP, forwarder), `setup.log`, `dbcheck.json`, `state.json` (lockout dedupe) |

`smb.conf` is written by the app on every start from `settings.json` (manual edits are overwritten; the
file says so in its header). Without a valid `settings.json` the domain cannot run: if `sam.ldb` is there all the
same, the app reports `state: failed` with `existing_domain: true` and refuses a new setup, which would delete the
domain. Only the rest of an unfinished setup is removed, recognised by the mark `.pk95ad-setup-unfinished` in the
`samba` volume that a setup sets at its start and removes as its last step (in the same volume as the domain, so a
lost `data` volume cannot fake it). A restart in the middle of a setup therefore ends in `failed`, never in
`ready`. `/etc/krb5.conf` is copied from `private/krb5.conf` on every start.

```ini
[global]
    netbios name = DC1
    realm = AD.EXAMPLE.COM
    workgroup = EXAMPLE
    server role = active directory domain controller
    dns forwarder = 127.0.0.1
    dns port = 5300
    interfaces = lo 192.0.2.10
    bind interfaces only = yes
    rpc server dynamic port range = 49152-49200
    idmap_ldb:use rfc2307 = yes
    acl_xattr:security_acl_name = user.NTACL
    dns update command = /usr/sbin/samba_dnsupdate --use-samba-tool
    ntp signd socket directory = /var/lib/samba/ntp_signd
    template shell = /bin/false
    template homedir = /nonexistent

[sysvol]
    path = /var/lib/samba/sysvol
    read only = No

[netlogon]
    path = /var/lib/samba/sysvol/ad.example.com/scripts
    read only = No
```

## Backup

`POST /core/backup/prepare` stops Samba (SIGTERM, wait up to 30 s, then SIGKILL) and keeps it stopped
(`samba.state: backup`), so no `ldb` transaction is open while Core copies the volumes. Core stops the container
right after; on the next start Samba runs again. If the container keeps running for 10 minutes (Core failed),
Samba is started again. Restore = Core restores the three volumes; nothing else is needed for a single DC
(no other DC has newer data – with more DCs a restored DC would need an authoritative restore, not v1).

## Group Policy

GPOs are created like `samba-tool gpo create` does, but locally: `groupPolicyContainer` with `CN=User` and
`CN=Machine` below `CN=Policies,CN=System`, then the folder `sysvol/<realm>/Policies/{GUID}` with `GPT.INI`,
`Machine/`, `User/`, then `samba-tool ntacl sysvolreset` so the folder gets the ACL derived from the GPO's
directory ACL. Links are the `gPLink` attribute (`[LDAP://cn={GUID},cn=policies,cn=system,DC=…;<opts>]`,
opts bit 1 = disabled, bit 2 = enforced; the last entry is link order 1), blocked inheritance is `gPOptions = 1`.

Settings: see `docs/api.md` → Curated settings. `Registry.pol` is read and written by `pk95ad/regpol.py`
(PReg v1: `PReg` + version 1, then `[key;value;type;size;data]` with UTF-16 LE strings). Version bump: the
changed half's counter + 1 in both `GPT.INI` and `versionNumber`, extension names updated – otherwise
Windows clients ignore the change.

## Web interface (standalone, optional)

Under PK95 Core, Core shows the AD pages. Without Core the app can serve the same pages itself, in PK95 Design (the
package `ui/` of PK95 Design at commit 062050f copied unchanged to `pk95ad/web/ui`, of `logos/` and `plans/` only AD's
own files, served under `/ui/`; every link carries `?v=<version>`, so an update never shows old styles). It is **off unless configured**: only `PK95_UI_PASSWORD` or `PK95_UI_PASSWORD_HASH`
(bcrypt, `python3-bcrypt` in the image) switch it on, optionally with `PK95_UI_USER` (default `admin`). Without them
`httpapi` never calls into `ui.py`: `/` and every route answer as before, in Core mode too.

- **Pages** (`pk95ad/web/pages/<page>.html`): static HTML in the blocks of PK95 Design with the texts, columns and
  dialogs of Core's AD pages, inside `web/templates/layout.html`. `{{icon:name}}` becomes a symbol of `ui/icons.svg`
  at start (an unknown name stops the start), the placeholders are filled in Python (`ui.fill`, one pass, values
  HTML-escaped). Plain JS fills the pages from the JSON API (`web/static/ad.js`; the policy page also
  `web/static/ad-gpo.js`) on top of `ui/pk95-ui.js`, which brings dialogs, confirm, toast, sorting, dropdowns and the
  connection notice: no second data layer, the bearer token never goes to the browser. The few styles of the app are
  `web/static/ad.css` (colours only through `var(--pk-…)`). The settings of a policy are their own view on the page
  (`/gpo?einstellungen=<id>`), wide enough for the preferences tables; one row of a list is edited in a dialog and
  saved with the page.
- **Unsaved input** is never replaced: the domain page refreshes every 30 s only while no dialog is open, no form has
  changes and no field has the focus. A lost connection shows the design's notice; an expired session leaves the page
  and its input in place with a note to sign in again in a new tab.
- **Error pages** (`web/templates/error.html`): a browser gets German pages for 403 (a form in the demo), 404, 419
  (an old logout form), 429 (too many failed logins, the button counts down) and 500; `/api` and `/core` keep
  answering JSON.
- **Login** `POST /login` (`username`, `password`, `remember`, `csrf_token`), `POST /logout`. The login form carries a token
  that must match the cookie `pk95ad_login` (double submit, `Path=/login`). User and password are compared in constant
  time (SHA-256 digests with `hmac.compare_digest`, or `bcrypt.checkpw`). After 5 failed logins from one address
  within 15 minutes further attempts answer `429` until the window has passed.
- **Visitor address** (login limit and log lines): the direct peer. Behind a reverse proxy all visitors would share
  its address, so `PK95_TRUSTED_PROXIES` (IPs or CIDRs, empty by default, also used in the demo) names the peers whose
  `X-Forwarded-For` counts: read from right to left, trusted addresses skipped, the first other one is the visitor
  (the first entry when all are trusted). What a visitor sends along stands further left and is never reached. No
  header, or an entry on the way that is no address: the peer. An IPv4-mapped IPv6 address counts as IPv4; an invalid
  entry of the variable is logged and ignored.
- **Session**: random 256-bit id in `pk95ad_session` (`HttpOnly`, `SameSite=Strict`, `Path=/`; `Secure` with
  `PK95_UI_SECURE_COOKIE=1` or when the request came with `X-Forwarded-Proto: https`), kept in memory as SHA-256 of
  the id: 12 h without a request or 24 h after the login end it, and so does a restart. With `remember=1`
  ("Angemeldet bleiben", password or passkey) the cookie gets `Max-Age=2592000` and the session lasts 30 days from
  the login instead (no idle limit); without it the cookie ends with the browser. Every session has its own CSRF
  token (`<meta name="csrf-token">`), required as `X-CSRF-Token` on every API call and as `csrf_token` on the logout
  form. The token is derived from the cookie value (HMAC-SHA256 keyed with it, base64url), so it never needs to be
  stored and reveals nothing about the cookie.
- **Remembered sessions** survive a restart (nightly updates): `<PK95AD_DATA_DIR>/ui-sessions.json` (0600, replaced
  atomically) holds per remembered session only the SHA-256 of the cookie value, the user and the login time (Unix
  seconds) – never the cookie, never the CSRF token (it comes from the cookie again on the first request). Sessions
  without "Angemeldet bleiben" stay in memory only. The file is rewritten on a remembered login, on logout, when the
  session limit evicts one and when an expired one is pruned (at start, on every new login, when it is next
  presented). It also holds a random salt and an account fingerprint, PBKDF2-HMAC-SHA256 (200 000 rounds) over
  `PK95_UI_USER` and the configured password (its SHA-256, or the bcrypt hash): when the user or the password
  changes, the loaded sessions are dropped. Slow and salted, so the file offers no fast way to test password
  guesses. An unreadable file starts empty. Session times use the wall clock (they must survive a reboot).
- **Passkeys** (`pk95ad/passkeys.py`, ui-kit README → Passkeys): WebAuthn with py_webauthn 2.2.0 (`webauthn`, the
  pure-Python wheel pinned by SHA-256 in the Dockerfile; its dependencies are Debian's `python3-cryptography`,
  `-cbor2`, `-asn1crypto`, `-openssl`, so Samba's Python keeps its own cryptography). Relying party: `PK95_UI_URL`,
  the HTTPS address of the interface behind a reverse proxy; RP id = its host, the one expected origin = its origin,
  RP name `PK95 AD`. Without it, with `http://`, an IP address, a path, or without the module, every passkey path
  (`/login/passkey*`, `/account/passkeys*`, `/account/confirm`) answers `404 {"error": reason}`: the login page shows
  no passkey button, `/account` shows the reason. Discoverable credentials (`residentKey: required`),
  `userVerification: preferred`, `attestation: none`; py_webauthn checks type, challenge, origin, RP id hash, user
  presence, the signature and that the signature counter grows (both 0 is allowed: synced passkeys never count); the
  app checks the user handle against its own.
  - Storage: `<PK95AD_DATA_DIR>/ui-passkeys.json` (0600, atomic write): a random 32-byte user handle and per
    credential id, public key (COSE), sign count, transports, AAGUID, name (1–60 characters), `created_at`,
    `last_used_at` (Unix seconds). At most 50. Keys, challenges and credentials are never logged (only names, the
    client address and the exception class of a rejection).
  - Challenges: single-use and 5 minutes. Registration: in the session. Sign-in (no session yet): keyed by the
    SHA-256 of the login form's double-submit token; `GET /login/passkey/options` and `POST /login/passkey` need that
    token as `X-CSRF-Token` and the `pk95ad_login` cookie. A failed passkey sign-in counts against the login limit.
  - `/account/*` needs the session (`401`) and its CSRF token (`403`), GET too. Adding (including its options) and
    removing need the password confirmed within 15 minutes, else `423`: a password login counts, a passkey login does
    not; `POST /account/confirm {password}` (wrong: `422`, rate-limited like the login).
  - `authenticator` in the list is the AAGUID's name from `pk95ad/aaguids.py` (the map PK95 Core uses, from
    laravel/passkeys) or `""`.
  - Body of these JSON requests at most 64 KiB, `Content-Type: application/json` (`415` otherwise).
- **Secrets** never go to the browser: password fields are read once when the form is sent and cleared right
  after, also when the server refuses; they are never pre-filled and never echoed (the login form echoes only the user
  name).
  The offline domain join (`POST /api/computers/odj`) is not offered and refuses the session.
- Every answer keeps `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`; HTML pages add a
  Content-Security-Policy (`script-src 'self'`: no inline scripts, no eval), `X-Frame-Options: DENY` and
  `Referrer-Policy: same-origin`. Static files are read once at start into a table: a request path only matches an
  entry of it, never the file system.
- Left out compared with Core, because they need other apps through Core: the conditional forwarding in PK95 DNS
  (panel "Weiterleitung in PK95 DNS"), "PK95 Time übernehmen" and "Als Netzlaufwerk verteilen" from PK95 File.
- Screenshots and the UI tests use the demo mode (below): the real interface against the fake domain.

## Demo mode

`PK95_DEMO=1` (`1`, `true`, `yes`, `on`) runs the app as a demo, after the rules of PK95 Core's ui-kit (v1.41.0,
`ui-kit/README.md` → "Demo mode"): for the PK95 website, a demo server and the screenshots.

- **Nothing real.** `__main__` never builds the `App`: no provisioning, no Samba, no chrony, no domain join, no
  resolver or forwarder check, no NTP query, no event to Core, no child process, no outgoing connection. The routes
  are answered by `pk95ad/demo.py`, an in-memory domain behind one lock, with the same paths, auth flags, request
  and answer shapes as `routes.py` (a test compares both route tables). The pure modules do the work as in the real
  app: `validate`, `gpsettings`, `drives`, `gpp`, `gplink`, `dnszone._check`, `ntptime.evaluate` and the NETLOGON
  functions of `sysvol` (without the ACL reset, which calls `samba-tool`). State `ready`, Samba and its services
  shown as running, NTP serving; the database check runs as a background job (a few seconds, also daily at 03:30).
- **Sample data** of Core's demo (`app/Demo/Apps/AdDemo.php` in v1.39.0, `pk95ad/demodata.py`): Muster GmbH,
  realm `ad.muster.example`, the DC `srv-dc01` on `192.168.10.10`, the same users, groups, computers, OUs, GPOs
  (settings, links, drives, local groups, printers, shortcuts), DNS records, logon scripts, password policy and
  time sources (`ptbtime1.ptb.de` and others, shown only, never contacted). The same ids (md5 of the key) and the
  same pseudo-random ages (PHP's Mt19937 seeded with crc32 of the key), all relative to the start. Where Core's
  demo only shows a picture and the real API answers differently, the demo follows the real API: lists sorted by
  name, members named by their `sAMAccountName` (computers with `$`), DNS names in lower case with the record
  ids of `dnszone`, computers list only the groups of `memberOf` (not the primary group), `effective_users`
  follows `member`/`memberOf` like Samba's in-chain search (not the primary group either).
- **Fresh on every start**: a new temporary directory (`pk95ad-demo-*`) holds the scripts folder and the remembered
  sessions of the interface; it is removed at the end. `PK95AD_DATA_DIR`, `/var/lib/samba` and `/etc/samba` are
  never read or written, so `docker run --rm -p 8389:8389 -e PK95_DEMO=1 …` needs neither volumes nor the host
  network.
- **Login** `demo` / `pk95-demo-2026`, without `PK95_UI_PASSWORD` (the `PK95_UI_*` account settings are ignored,
  `PK95_UI_SECURE_COOKIE` and `PK95_TRUSTED_PROXIES` apply). The login page shows both (the `PK95:DEMO` block of `templates/login.html`),
  every page the demo banner (`templates/layout.html`, also on `/account`); outside the demo both blocks are left
  out. The login limit stays on.
- **API**: the interface uses its session as always. The bearer API works as without the demo: only with
  `PK95AD_TOKEN` (32+ characters); without it every bearer call gets `401`, the session is the only way in.
- **Under Core** (`PK95_CORE_MODE=1`) `PK95_DEMO` is ignored, with one warning in the log.

### Read-only (1.9.0)

The demo is public, so visitors cannot change anything: every request that is not `GET` (or `HEAD`) answers
`403 {"error": "In der Demo nicht möglich."}`. The lock is central and denies by default:

- **API:** the HTTP server asks `Router.locked(route)` after the authentication and before it looks at the body
  (`httpapi.py`). The demo's router carries the allow-list in `Router.writes`; the real app's is `None`, nothing is
  locked there. A new route in `routes.py` needs a twin in `demo.py` (a test compares the tables) and is locked
  without doing anything.
- **Interface:** `Ui.handle` does the same for its own paths (`/login`, `/logout`, `/account/*`, the pages).
- **Allow-list:** `demo.ALLOWED_WRITES`, the one place, each entry with its reason:

| Allowed | Why it is harmless |
|---|---|
| `POST /login` | creates the visitor's own session only; the login limit stays on |
| `POST /logout` | ends the visitor's own session only |

No route of the API is on it: AD has no test, check or preview that stores nothing. `POST /api/domain/dbcheck` is
locked too, because its state and last result are shown to every visitor (and `fix` would repair); the daily check
still runs inside the demo. `POST /core/backup/prepare` is only for Core, which never runs the demo.

Every `GET` works on the sample data: lists, search, filters, paging, the details behind each dialog and the GPO
editor. Forms can be filled in; saving shows the 403 as a toast (`fail()` in `ad.js`), the dialog stays open. Two `GET` paths of the
interface are special: `/account/passkeys` is always `[]`, `/login/passkey/options` and
`/account/passkeys/options` are locked; the passkey page shows the reason below the form.

The write handlers of `demo.py` are not reachable in the demo. The tests of the interface use them as a backend
without Samba (`router.writes = None`).

## Monitoring and events

- Samba process: restart with backoff after an unexpected exit; `ad.samba.down` after an exit or 60 s without
  LDAP/Kerberos answering, `ad.samba.up` on recovery.
- Lockouts: every 30 s the users with `lockoutTime > 0` are compared with the last seen value
  (`state.json`); a new lockout sends `ad.user.locked_out` once.
- dbcheck: daily at 03:30 local time (`TZ`) without fix; errors → `ad.dbcheck.failed`.
