# DARI 2 - IT Infrastructure Management System

DARI 2 manages the users of a compute cluster in one place: a web portal for accounts and
approvals, an LDAP directory for Linux logins, an OpenVPN server with OTP, home directories and
NFS shares on compute/storage nodes, and an OAuth2/OpenID Connect provider for single sign-on.

It is a single Rust binary (`dari`) plus a static web UI, without Python or Node at
runtime, and uses **post-quantum cryptography only** for the VPN and LDAPS.

## Features

- **Users and approvals**: registration with e-mail verification, admin approval, guests with
  expiry dates, group admins, automatic deactivation of expired users (accounts are never removed automatically; the home of a deactivated user on the dari-home storage server is archived and removed after that server's `home_removal_days`, 0 = never, the default)
- **LDAP directory** (OpenLDAP) for Linux logins: `{ARGON2}` password hashes, password policy
  (lockout after failed logins, deactivation = account lock), per-node read ACLs
- **VPN**: OpenVPN with LDAP password + TOTP, session tokens for reconnects, fixed per-device IPs,
  per-user forwarding policy (users reach only the servers their groups allow)
- **Compute/storage nodes**: Debian packages that configure LDAP logins, NFS homes/shares (private
  NFS network per building), local scratch and GPU monitoring
- **Site satellites**: one small host per building with a read-only LDAP replica (logins keep
  working when the central DARI is unreachable) and a site-to-site WireGuard router that routes
  the buildings' NFS networks without NAT ([site/README.md](site/README.md))
- **Lab admins**: `nfssudo` (fixed root file operations on their lab's NFS data), `sudo` on
  lab-owned servers, package requests for shared servers
- **SSO**: DARI is an OAuth2 / OpenID Connect provider (authorization code + PKCE, refresh token
  rotation, optional MFA with the VPN TOTP, consent, group restrictions)
- **Admin UI**: users, groups, servers, NFS shares, OIDC clients, settings, bulk e-mail, logs

## Architecture

| service | image | runs as | role |
|---|---|---|---|
| `db` | `postgres:18-alpine` | postgres | database |
| `ldap` | `./ldap` (Alpine, slapd 2.6) | ldap | LDAPS :636 (published), ldapi socket in volume `ldap_run` |
| `dari` | `./server` → `dari serve` | uid 10001, read-only, no capabilities | REST API `/api`, OIDC `/oauth`, `/.well-known`, scheduler, DB migrations (HTTP :8080, internal only) |
| `agent` | same image → `dari agent` | root with CHOWN, DAC_OVERRIDE, FOWNER only | privileged jobs: home directories, archives, VPN OTP files, VPN session kills, VPN policy files |
| `vpn` | `./vpn` (Alpine, OpenVPN 2.7) | OpenVPN drops to nobody | VPN :1194 udp + tcp (host port `VPN_PORT`) |
| `caddy` | `./web` (SPA build + `caddy:2-alpine`) | | HTTPS :443/:80 (public), serves the SPA, proxies `/api/*`, `/oauth/*`, `/.well-known/*`, `/health` to `dari:8080`; `/admin*` and `/init` answer 404 |
| `caddy-admin` | same web image, `caddy/Caddyfile.admin` | host network, only NET_BIND_SERVICE | **admin panel** on the local address(es) `ADMIN_BIND` only (HTTPS, Caddy local CA); `/api/*` → dari's admin unix socket |
| `host-guard` | server image → `dari host-guard` | root with NET_ADMIN only, host network | nftables: admin port only from the designated terminals (IP + MAC), optional LDAPS source list; routes of the DARI host to the other buildings' site networks |

Each building with site satellites runs [site/compose.yml](site/compose.yml): `ldap`
(`LDAP_ROLE=consumer`, syncrepl replica) and `site` (`dari site`: replica configuration,
WireGuard `dari-site`, routes, nftables forwarding policy).

- The **admin panel is not reachable on the public 80/443 at all**: dari has two listeners —
  the public one (TCP :8080 behind `caddy`) has no admin route (404), the admin one is a unix
  socket (volume `admin_sock`) that only `caddy-admin` can reach. See [Admin panel](#admin-panel).
- `dari` talks to LDAP over the **ldapi** socket with **SASL EXTERNAL** (peer credentials): uid
  10001 (`dari`) and uid 0 (`agent`) are granted `manage` by the directory ACLs. dari holds no LDAP
  password. User passwords are verified by a real LDAP bind as the user.
- Work that needs root (files under `/mnt/dari-home`, `/etc/qr`, the VPN management sockets) is
  queued as jobs in PostgreSQL and executed by the `agent`; the web-facing process has no
  privileges.
- The web UI is the Svelte app in `frontend/` built as a static single-page app. Caddy sends a
  strict Content-Security-Policy (script hashes computed at image build), HSTS and other security
  headers, and passes the real client address to dari in `X-Forwarded-For`.

## Security model: post-quantum only

| channel | protection |
|---|---|
| VPN (OpenVPN) | TLS 1.3, groups `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024` only, ML-DSA-65 CA and server certificate, tls-crypt, AES-256-GCM / ChaCha20-Poly1305 |
| LDAPS (:636) | TLS 1.3, same ML-KEM groups only, ML-DSA-65 CA and server certificate |
| node ↔ DARI API | HTTPS; the node packages require ML-KEM key exchange (`curl --curves X25519MLKEM768:…`) |
| NFS between buildings | routed through the satellites' site-to-site WireGuard tunnel with a 256-bit pre-shared key per site pair (keys delivered over the ML-KEM API) |
| LDAP replication (satellite ↔ central) | syncrepl over LDAPS: TLS 1.3, ML-KEM groups only, central CA pinned; per-site replication account |
| satellite ↔ DARI API | HTTPS with ML-KEM key exchange only (rustls, `X25519MLKEM768`/`SecP256r1MLKEM768`/`SecP384r1MLKEM1024`) |
| NFS within a site | plain NFS on the site's private NFS network (no encryption; keep that network physically private) |
| web portal | Caddy negotiates X25519MLKEM768 with current browsers; the public certificate stays ECDSA (browsers do not support ML-DSA yet) |
| OIDC ID tokens | RS256 (no relying party supports ML-DSA JOSE yet); transport is PQ |

There is **no classical fallback** on the VPN and LDAPS: old clients fail the handshake.

**Client requirements**

- VPN: **OpenVPN ≥ 2.6.14 or 2.7 built with OpenSSL ≥ 3.5** (OpenVPN Connect only if built on
  OpenSSL ≥ 3.5). The profile has no `tls-groups` line; OpenSSL 3.5 offers ML-KEM by default.
- Compute/desktop/storage nodes: Debian/Ubuntu with systemd. With OpenSSL ≥ 3.5 (Debian 13,
  Ubuntu 26.04) `libldap` and `curl` connect directly; older systems (e.g. Ubuntu 22.04/24.04)
  go through the packages' static `dari-node` (API) and `dari-ldap-relay` (LDAP).
- LDAP clients outside the packages: OpenLDAP `libldap` with OpenSSL ≥ 3.5.

## Quick start

Prerequisites: Docker with Compose v2, a Linux host with `/dev/net/tun` and the `ip_set` /
`xt_set` kernel modules (VPN policy), DNS name for `SITE_DOMAIN`, ports 80/443/636 and `VPN_PORT` (default 1194) open; the admin port (`ADMIN_BIND`, default
127.0.0.1:9443) on the internal network only.

```bash
git clone <repository-url> dari && cd dari
cp .env.example .env
# set SECRET_KEY, DB_PASSWORD (each: openssl rand -base64 48), SITE_DOMAIN,
# LDAP_DOMAIN/LDAP_BASE_DN, VPN_*, EMAIL_*, ADMIN_BIND (internal address), ADMIN_TERMINALS
docker compose up -d --build
docker compose logs dari | grep -i init     # one-time INIT_TOKEN (unless set in .env)
docker compose exec caddy-admin cat /data/caddy/pki/authorities/local/root.crt > dari-admin-ca.crt
```

On a designated admin terminal, trust `dari-admin-ca.crt` (the admin site's local CA), open
`https://<ADMIN_BIND>/init`, enter the init token and create the first **admin account** (with the
system settings, including the service and host names that authenticator apps show for TOTP;
the favicon is converted from the logo unless a separate favicon image is given),
then log in at `https://<ADMIN_BIND>/admin/login` and enroll TOTP. Until this setup is done the
public site does not work (the API answers 503 `not_initialized`, the portal shows a "not set up
yet" page).

Host directories used by the agent: `/mnt/dari-home` (homes), `/mnt/archive` (archived homes of
removed users), `/etc/skel` (template).

Deployment requirements: homes are owned by uids/gids ≥ 70000. When the agent manages homes
locally (no dari-home storage server configured), `HOME_ROOT` must accept those ids — an
**unprivileged LXC/container whose uid map ends at 65535 cannot** (chown fails with EINVAL). The
agent checks this at start and logs `HOME_ROOT cannot hold uids >= 70000 …`; then configure a
dari-home storage server (Admin > NFS shares) or extend the container's idmap. Docker hosts where
`RLIMIT_NOFILE` is huge (stock Debian) are handled by `ulimits.nofile` on `ldap` and a cap in
`ldap/start.sh`.

### Development

```bash
docker compose -f compose-dev.yml up --build     # http://localhost:8080
```

Same services, plain HTTP through Caddy on port 8080 (`DEV_PUBLIC_URL`), the admin panel on
`https://localhost:9443` (caddy-admin, local CA; no host guard in dev), local `./dari-home` and
`./archive`, debug logging (`DEV_RUST_LOG`). dari is never published directly; for UI work run
`pnpm run dev` in `frontend/` (it proxies `/api`, `/oauth`, `/.well-known` to
`http://localhost:8080`). Rust: `cd server && cargo test`.

## Configuration (.env)

See [.env.example](.env.example). Main variables:

| variable | purpose |
|---|---|
| `SECRET_KEY` | master key (≥ 32 chars); encrypts OTP secrets, site WireGuard PSKs, replication passwords, OIDC signing keys — never change it later |
| `DB_NAME`, `DB_USER`, `DB_PASSWORD` | PostgreSQL |
| `SITE_DOMAIN`, `SITE_ALIASES` | host names served by Caddy; `SITE_DOMAIN` is also the VPN and LDAP host name |
| `PUBLIC_URL` | portal origin and OIDC issuer (default `https://$SITE_DOMAIN`) |
| `INIT_TOKEN` | token for creating the first admin account on the admin address (optional; generated and logged if empty) |
| `ADMIN_BIND` | local address(es) of the admin site, comma-separated `ip[:port]` (default `127.0.0.1:9443`; never a wildcard) |
| `ADMIN_HOSTNAMES` | optional internal DNS names of the admin site |
| `ADMIN_GROUP_NETS` | networks (IPs/CIDRs) from which group and lab admins (role `group`) use the admin site; admin accounts still need a designated terminal, and `/api/init` stays terminal-only; empty = terminals only |
| `ADMIN_TERMINALS` | designated admin terminals (≤ 256), comma-separated `ip` or `ip@mac` (IPv4/IPv6); empty = only the DARI host itself (loopback and its `ADMIN_BIND` addresses); invalid = dari and host-guard refuse to start |
| `LDAPS_ALLOWED` | optional IPs/CIDRs allowed to reach LDAPS 636 (host guard); empty = open |
| `TRUSTED_PROXIES` | who may set `X-Forwarded-For` for dari (default `caddy`) |
| `CADDY_GLOBAL_OPTIONS`, `CADDY_TRUSTED_PROXIES` | Caddy behind a TLS front proxy (`local_certs`, proxy CIDRs) |
| `LDAP_DOMAIN`, `LDAP_BASE_DN`, `LDAP_ORGANISATION` | directory base (`LDAP_BASE_DN` derived from the domain when empty) |
| `LDAP_ADMIN_PASSWORD` | not used any more (the directory has no rootdn password; remove it from `.env`) |
| `LDAP_PUBLIC_URI` | LDAP URI given to nodes (default `ldaps://$SITE_DOMAIN`) |
| `LABADM_GID_RANGE` | gids of the `labadm-<lab>` groups, `MIN-MAX` (default `90000-99999`); a lab whose gid falls outside gets a new one at the next sync |
| `LDAP_TLS_VERIFY_CLIENT` | node client certificates on LDAPS: `allow` (default; checked when presented), `demand` (only registered servers get an LDAPS session; switch once every node has a certificate, see `servers.client_cert_expires`), `never` |
| `VPN_SUBNET`, `VPN_PUSH_ROUTES`, `VPN_NAT_HOSTS` | client subnet (first half UDP, second half TCP), pushed routes, hosts reachable on 80/443 via NAT |
| `VPN_SESSION_LIFETIME`, `VPN_SESSION_RENEWAL` | session token lifetime (default 12 h) and renewal (default 1 h) |
| `VPN_MAX_DEVICES` | devices per user with a fixed VPN IP (default 5) |
| `VPN_PORT` | VPN port published on the host (udp + tcp) and used in the client profile (default 1194) |
| `VPN_UDP_PORT`, `VPN_TCP_PORT` | ports in the client profile when a firewall in front forwards other public ports to `VPN_PORT` (default `VPN_PORT`; `off` leaves the protocol out of the profile) |
| `WG_SUBNET`, `WG_PORT` | site-to-site overlay (one address per satellite, default `10.250.0.0/16`) and the default WireGuard port (51820) |
| `EMAIL_*` | SMTP defaults (can be changed in Admin > Email) |
| `LDAP_CERT_RENEW_DAYS`, `VPN_CERT_RENEW_DAYS` | certificate renewal margin |
| `AUTO_UPDATE_SCHEDULE`, `AUTO_UPDATE_REBUILD_DAYS` | security updates |
| `TZ`, `RUST_LOG` | scheduler time zone (Asia/Seoul), log filter |

## Admin panel

Administration happens only on the **admin site** (`caddy-admin`), never on the public
80/443 (security review requirements):

- **Separate listener.** dari serves the admin API on a unix socket (`ADMIN_SOCKET`, default
  `/run/dari-admin/admin.sock`, volume `admin_sock`) that only `caddy-admin` mounts. The public
  listener has **no admin route at all** (404, also with a staff session). `caddy-admin` runs in the
  host network and binds exactly the addresses of `ADMIN_BIND` (HTTPS with Caddy's local CA, IP SAN
  certificates; HTTP/1.1 + HTTP/2, TLS 1.3 with X25519MLKEM768 **only** — classical-only clients are refused, so admin PCs need a current browser: Chrome/Edge 131+, Firefox 132+, Safari 26+). The public site answers `/admin*`
  and `/init` with 404.
- **Designated terminals.** `ADMIN_TERMINALS` lists the admin PCs (`ip` or `ip@mac`, e.g.
  `192.168.1.20@aa:bb:cc:dd:ee:01,192.168.1.21`; the same IP may appear with several MACs — wired
  and wireless — and vice versa). Two layers: `host-guard` (nftables table `inet dari_guard`,
  input hook) drops packets to the admin port(s) unless they come from a listed IP (and MAC, for
  `ip@mac` entries; MACs can only be checked for terminals on the same L2 segment as the DARI
  host), and dari answers 404 to any other client IP. The DARI host itself is always allowed:
  loopback and its own `ADMIN_BIND` addresses (a browser on the host connects from the bind address
  over `lo`, which host-guard accepts; packets from outside with a local source address are dropped
  by the kernel). No VPN path to the admin port exists (no remote administration).
- **Admin accounts** are separate from portal users (table `admin_accounts`: no LDAP entry, Linux
  account, VPN or SSO; they cannot log in to the portal, and `is_staff` users get no admin rights).
  The first one is created by `/api/init` (INIT_TOKEN) on the admin site, further ones under
  Admin > Admin accounts (create, disable, reset password + TOTP; you cannot disable or reset
  yourself or disable the last one). Accounts created or reset by another admin get a one-time
  password and choose their own at the first login. Password policy as for users (≥ `PASSWORD_MIN_LENGTH` characters, default 12).
- **Superusers** (`admin_accounts.is_superuser`; the init account is one) manage admin accounts
  (create, role, disable, reset), system settings and e-mail, appoint lab admins (group admins),
  and manage sites and the dari-home server. Other admin accounts do the day-to-day work (users,
  groups, servers, shares, packages, OAuth clients, logs) and can only edit their own account;
  superuser-only endpoints answer them 403 `superuser_required`. One enabled superuser always
  remains, and nobody changes their own role.
- **Group and lab admins** manage their own groups and labs on the admin site (the portal has no
  management pages): they sign in there with their LDAP password and VPN OTP; the first login
  creates their admin account (role `group`, linked to their Linux user). They see the members of
  their groups (Users), their groups' external OAuth access and their labs (Groups), never the
  System section; every other admin endpoint answers them 403 `admin_required`. Losing the role
  ends the access at the next request. An admin account linked to a Linux user (`ldap_user`) also
  uses that user's LDAP password and VPN OTP.
- **Menu**: the navbar has the sections Users, Groups and System; the sidebar lists the pages of
  the current section.
- **TOTP is mandatory**: the login page checks username + password first and asks for the 6-digit
  code on a second screen (the code is sent with the credentials again); an account without TOTP
  enrolls it at the first login (QR code / secret). 5 failed logins (password or code) lock the
  account for 15 minutes; logins are also rate-limited per IP.
- **Sessions**: cookie `__Host-dari_admin` (Secure, HttpOnly, SameSite=Strict), table
  `admin_sessions`, 8 h absolute lifetime, 30 min idle timeout. Portal cookies (`dari_session`) are
  never accepted on the admin listener and vice versa. CSRF: `X-DARI-CSRF: 1` and an `Origin` equal
  to one of the admin origins (`https://<ADMIN_BIND>` / `https://<ADMIN_HOSTNAMES>:<port>`).
- **Trusting the local CA** (once per admin PC):
  `docker compose exec caddy-admin cat /data/caddy/pki/authorities/local/root.crt > dari-admin-ca.crt`
  and import it as a trusted root (it lives in `./db/caddy_admin_data`; keep that directory).
- **Audit / access log (접속기록)**: every admin login, failure and state-changing request is logged
  (service `Admin`, admin account + client IP), as are portal logins (with IP), SSO, lab admin
  actions and VPN connect / disconnect / login failures (service `VPN`, ingested by the agent from
  `./db/vpn_events`). Admin > Access log filters by period, service, user/admin and failures and
  exports CSV. DB log lines are kept `log_retention_days` (Admin > Settings, default 400, minimum
  190 days) and survive the removal of the user; Caddy access logs are rolled daily and kept 190
  days (`./db/caddy_logs`, `./db/caddy_admin_logs`).
- **Ports**: published are exactly 80/443 (public portal, SSO, node API), `VPN_PORT` udp+tcp, 636
  (LDAPS for nodes/satellites; restrict with `LDAPS_ALLOWED`) and the admin address(es).
  `sudo scripts/port-check.sh --env-file .env` compares the host's listening sockets with that list.
- **Keys**: TOTP secrets (users and admins), WireGuard PSKs, replication passwords and OIDC signing
  keys are sealed with keys derived from `SECRET_KEY` (HKDF → XChaCha20-Poly1305); keep `.env`
  root-only and back it up separately from the database. Names/e-mail addresses are stored in
  plain text in PostgreSQL (open item).
- **LDAP** has no rootdn password (`olcRootPW` is removed on start); the only administrative path is
  the ldapi socket with peer credentials (root / uid 10001 inside the containers). Caddy's admin
  API is disabled (`admin off`) in both Caddy services.

## Users

- **Regular users** have a Linux account (uid ≥ 70000) and an LDAP entry; the LDAP password is the
  only password (portal, SSH, VPN). Hashes are `{ARGON2}` (argon2id); old `{SSHA}` hashes keep
  working and are re-hashed at the next portal login.
- **Guests** (`guest<N>`, created by admins under Admin > Users) have no Linux account and never
  appear on compute/storage nodes, but can use the **VPN** and **SSO**. Their password hash
  (argon2id) is stored in the database and mirrored as `{ARGON2}` into `cn=guest<N>,ou=guests,<base>`
  (an `inetOrgPerson` without `posixAccount`; node ACLs cover only `ou=users`/`ou=groups`, and
  guests cannot write their own LDAP password). Every password write (creation, admin reset,
  `/api/password`) updates both; `dari serve` re-mirrors all guests with the automatic LDAP
  reconciliation (below). Guests imported from DARI 1.x still have a Django pbkdf2 hash, which LDAP
  cannot verify: their entry is created at their next portal login (the start log counts them).
  An e-mail address entered by an admin counts as verified.
- **LDAP reconciliation** is automatic, there is no manual step: `dari serve` rebuilds missing
  entries, fixes attributes and members and removes stale entries from the DB at start, compares
  user and group names every minute (a recreated or restored directory is repaired within a
  minute) and reconciles fully every hour. Passwords and locks of existing entries are never
  written. Mutating requests and the reconciliation are serialized (handlers write LDAP before
  their DB commit), so it never acts on a half-finished change.
- **Deactivation** (expiry or admin) locks the LDAP entry (`pwdAccountLockedTime`, also for
  guests in `ou=guests`), revokes VPN
  access (OTP file removed, sessions killed) and ends portal sessions. Six months after expiry the
  home directory is archived to `/mnt/archive` and the account is removed (daily at 00:00).
- Identity plugin (optional, `IDENTITY_PLUGIN_URL`): registration starts with a lookup of the student / staff
  number and the institution password in the institution's own service; the returned name, department,
  position and status are shown on the form and stored (one account per number). Interface:
  [docs/identity-plugin.md](docs/identity-plugin.md); each institution writes its own plugin.
- SCIM (optional, `SCIM_URL` + `SCIM_TOKEN`): a name changed in DARI is pushed at once to an application
  with its own user list, e.g. Zulip (`https://<chat host>/scim/v2`, bearer token from its `SCIM_CONFIG`
  with `name_formatted_included: True`); all names are also compared at start and daily. Accounts are
  matched by email; only the name is written.
- Password policy: `PASSWORD_MIN_LENGTH` (default 12) to 256 characters, not the username, not a common password. LDAP locks an
  account for 15 minutes after 10 failed binds.

## VPN

For users:

1. Portal > VPN: enable OTP and scan the QR code (Google Authenticator, FreeOTP, …).
2. Download the profile (logged in; `GET /api/vpn/profile`).
3. Connect with a client that meets the requirements above: username = Linux username (guests:
   their guest ID, e.g. `guest3`), password = LDAP / portal password, then the 6-digit OTP at the
   challenge prompt.

Details:

- PAM stack: `vpn/scripts/ldap-auth.sh` (simple bind as `cn=<user>,ou=users`, and if that fails
  with invalid credentials / no such object, as `cn=<user>,ou=guests`, over ldapi; ppolicy applies) +
  `pam_google_authenticator` (`/etc/qr/<user>`, rate limit, no code reuse).
- The VPN name is the Linux username; guests without a Linux account use their guest ID
  (`/etc/qr/guest<N>`, OpenVPN common name, policy `acl`).
- After login the server issues a session token (`auth-gen-token`): reconnects and hourly key
  renegotiation don't ask for the OTP until `VPN_SESSION_LIFETIME`. `client-connect.sh` rejects a
  user whose `/etc/qr/<user>` is gone, so revoked users can't reconnect with a token; the agent also
  kills their live sessions over the management sockets.
- Every device (username + `IV_HWADDR`) keeps its VPN IP (`db/vpn_pki/ipmap/ip-map`).
- Forwarding policy: new flows from the tunnel are dropped unless the pair (client IP, server IP)
  is in the ipset `vpn_allow`, rebuilt every 5 s from the OpenVPN status and
  `db/vpn_policy/acl` (written by the agent: servers without group restriction plus servers whose
  allowed groups contain the user; guests have no groups and reach only the unrestricted servers). Traffic to managed servers is masqueraded. `VPN_NAT_HOSTS` are
  reachable on 80/443 for everyone.
- PKI (`db/vpn_pki`): ML-DSA-65 CA (10 years), server certificate (825 days, renewed
  automatically), tls-crypt key, token secret, all generated with `openssl`/`openvpn`.

## Single sign-on (OIDC)

- Issuer `PUBLIC_URL`; discovery at `/.well-known/openid-configuration`; endpoints `/oauth/authorize`,
  `/oauth/token`, `/oauth/userinfo`, `/oauth/jwks`, `/oauth/revoke`, `/oauth/introspect`,
  `/oauth/logout`.
- Clients are managed in **Admin > OAuth clients** (secret shown once). Authorization code flow with
  **PKCE S256 required**, exact redirect URI match, refresh token rotation with reuse detection.
- Per client: require MFA (TOTP of the VPN enrolment), skip consent, restrict to groups.
- Scopes: `openid`, `profile`, `email`, `groups` (Linux group names); `dari_admin: true` claim for
  staff.
- **API scopes** let an application call the API of another one on behalf of a user (e.g. an AI
  assistant that edits a wiki through its MCP server). Register the scope in **Admin > OAuth
  clients** with a name, the resource URI of the API and the groups that may use it, then allow it
  for the clients that need it. A client requests it like any other scope (with the RFC 8707
  `resource` parameter or without). The access token is then a JWT (RFC 9068, RS256, 10 minutes)
  which the API checks by itself: signature (`/oauth/jwks`), `iss` = `PUBLIC_URL`, `aud` = its
  resource URI, `exp` and `scope`. `sub` is the user; `preferred_username` and `email` are there if
  the client also requested `profile` and `email`. The client and the group membership are checked
  again at every refresh, so a user removed from the group loses access within 10 minutes. Scopes of
  different APIs cannot be combined in one token.
- **Self-registration** (RFC 7591, `/oauth/register`) lets clients such as AI assistants connect to an
  API without anyone copying a client ID or secret. It is off unless an API scope allows it. Such a
  client has no secret (PKCE only), always shows the consent page with the address it connects to,
  works only together with such a scope (so only for users in its groups), and is deleted when unused.
  Switching the option off also stops the clients that registered through it.
- Access: active account and a verified e-mail address — or a **guest** account (admin-vetted):
  guests get `preferred_username` = guest ID, `groups: []`, a truthful `email_verified` and the claim
  `dari_guest: true`. Clients restricted to groups stay closed to guests (they have no groups).

## Compute and storage nodes

Register the server in **Admin > Servers** (the API key is shown once), then install the package:

- [client/README.md](client/README.md) — nslcd (PQ LDAPS, pinned CA, per-node bind
  DN, `nss_min_uid 70000`, the building's replica first), autofs homes/shares, routes to the
  other buildings, all-smi
- [storage-node/README.md](storage-node/README.md) — NFS exports to the clients' NFS addresses
  only, `root_squash`

Nodes no longer run WireGuard themselves (packages ≥ 2.2.0); `POST /api/node/wireguard` answers
`410 Gone`.

Build the packages with `client/build.sh` / `storage-node/build.sh`. Both ship the
`dari-node` helper (node ops executor, `nfssudo`, sudo audit forwarder).

## Sites, NFS and lab admins

**Sites** (Admin > Sites) are buildings with a private NFS network (e.g. `192.168.10.0/24`). A server
gets a site and an NFS IP inside that subnet (Admin > Servers). Two servers are in the *same site*
when both have the same site and an NFS IP; a server without a site (or without an NFS IP) is a site
of its own.

- Same site: NFS goes over the private network to the storage server's NFS IP, unencrypted.
- Different sites: NFS is routed (no NAT) via the buildings' **site satellites**
  ([site/README.md](site/README.md)), which link every pair of buildings with a WireGuard tunnel
  (overlay `WG_SUBNET`, PSK per site pair). The node packages get routes
  `<other site subnet> via <own satellite>`, and storage servers see the clients' real NFS
  addresses. The satellites forward only NFS (TCP 2049), ICMP and the **site forward ports**
  (Admin > Settings); the central DARI host's address on a site network (**central NFS IP**) may
  reach every port.
- Each satellite runs a read-only LDAP replica. Nodes of its building get `ldap_uris` with the
  replica first and the central LDAPS second, and a CA bundle with both CAs.
- Satellite API (`Authorization: Bearer <site key>`): `GET /api/site/config`,
  `POST /api/site/register`, `POST /api/site/heartbeat`. Each site has an LDAP replication
  account `cn=site-<id>,ou=sites` (read access to `ou=users`, `ou=groups`, `ou=nodes`,
  `ou=policies` only).
- Central routes: the agent writes `db/vpn_policy/routes` (`<subnet> <satellite IP>` for every
  other active site), and `host-guard` applies them on the DARI host, so
  VPN users (masqueraded to the host) and the portal reach servers in every building.
- `GET /api/node/config` gives each compute node the `address` (+ `same_site`) of every share it may
  mount and of the dari-home server; `GET /api/storage/config` gives each storage server exactly the
  matching clients: a share is exported only to compute nodes that mount it (share groups ∩ the
  node's allowed groups, share server list), and **each home is exported separately**
  (`<home_root>/<user>`) to just the compute nodes the user may log in to.
- Export options: `rw,sync,no_subtree_check,root_squash,sec=sys,secure`, mountd `--manage-gids`.

**Risk statement.** `sec=sys` trusts the client: root on a compute node can act as any uid whose files
that node mounts. That is why exports are scoped per node, and why a lab-owned node (whose root is
the lab's admins) only ever mounts its own lab's data plus the homes of users allowed on it. Do not
give anyone root on a shared node.

**Labs and lab admins.** A lab is a Linux group; its group admins (Admin > Group admins) are the lab
admins. For each lab with at least one admin DARI keeps an LDAP group `labadm-<lab>` (gid from
`LABADM_GID_RANGE`, default 90000–99999, members = the admins' Linux names); regular group names may not start with `labadm-`.
A node that sees a lab also sees its `labadm-` group.

- **nfssudo** (on compute nodes, lab admins only, no staff bypass): `nfssudo chown|chgrp|chmod|rm|takeover|fixperm [-R] …`
  runs a fixed set of file operations as root **on the storage server**, only on entries whose group
  is a lab the caller administers. On a lab-owned node only that lab counts. The password is checked
  with an LDAP bind (ppolicy and rate limits apply); a grant lasts 5 minutes. `chown` targets must be
  members of the entry's lab; `chmod` never sets setuid/sticky; `rm` never removes an export or home
  root; `takeover` makes the caller the owner; `fixperm` sets group-setgid and the
  `labadm-<lab>`/`<lab>` ACLs. Every request is logged (service "LabAdmin", Lab page).
- **Owner lab** (Admin > Servers, compute only, must be one of the server's allowed groups): the
  lab's admins get full `sudo` on that server (`%labadm-<lab> ALL=(ALL:ALL) ALL`, password via LDAP,
  `log_output`); sudo use is forwarded to DARI as LabAdmin lines (best effort).
- **Package requests** (shared compute servers, i.e. no owner lab): lab admins request
  `apt install/remove` on servers their labs may use; admins approve or reject (Admin > Package
  requests); the node applies approved requests with a simulated run first and refuses removals of
  anything it did not install for a request, protected/essential packages and unsigned sources.
- **Scratch**: every compute node has one local scratch directory (default `/scratch`, root:root
  1777 like `/tmp`) with an optional age-based purge (days, 0 = never).
- **Node ops**: work for nodes (`nfs.*`, `apt.*`, and `home.*` when a dari-home storage server is
  configured) is queued in DARI; `dari-node ops` long-polls `GET /api/node/ops/next` and reports
  results. Without a dari-home server the DARI agent keeps managing homes in `HOME_ROOT`; with one,
  homes are created/renamed/archived (`<home_root>/.archive/`) by that storage node.

## Upgrading from DARI 1.x (Django)

This is a one-time cutover; plan a maintenance window.

**What users must do afterwards**

- Log in to the portal again (sessions are not migrated). Passwords and OTP authenticator entries
  stay the same.
- **Update the VPN client** to OpenVPN ≥ 2.6.14 / 2.7 with OpenSSL ≥ 3.5 and **download the new
  profile**: the VPN PKI is replaced by an ML-DSA one, old profiles stop working.

**Procedure**

1. Announce the client requirement. Make sure all compute/storage nodes run Debian 13 / Ubuntu
   26.04 (or plan to upgrade them; until their package is upgraded they lose LDAP and NFS, because
   anonymous LDAP reads and plain NFS are gone).
2. Back up:
   ```bash
   docker compose exec db pg_dump -U dari dari > backup-1x.sql
   docker compose down
   sudo tar czf backup-1x-db.tgz db/
   ```
3. Check out the new version and edit `.env`: remove `RABBITMQ_*` and `CELERY_CONCURRENCY`, add
   `PUBLIC_URL` (if not `https://$SITE_DOMAIN`), `WG_SUBNET`, `WG_PORT`, optionally `INIT_TOKEN`;
   `SECRET_KEY` must be ≥ 32 characters (a fresh `openssl rand -base64 48` is fine — nothing
   encrypted with the old key is carried over). Consider the new VPN session defaults
   (`VPN_SESSION_LIFETIME=43200`, `VPN_SESSION_RENEWAL=3600`).
4. `docker compose up -d --build --remove-orphans` (removes backend, frontend, celery, rabbitmq).
   On first start:
   - `ldap` upgrades the existing directory in place: argon2 + ppolicy modules, password policy,
     `ou=nodes`/`ou=policies`, peercred ACLs and limits, TLS 1.3 + ML-KEM only. The EC
     certificates are replaced by ML-DSA ones (old files in `db/ldap_certs/backup-classical-*`).
     Plain LDAP on port 389 is no longer served.
   - `vpn` creates the ML-DSA PKI in `db/vpn_pki` and migrates the per-device IP map; the old
     easy-rsa PKI in `db/vpn_easy_rsa` is mounted read-only and left untouched.
   - `dari` creates the new schema and imports the Django data in one transaction (ids kept, server
     API keys keep working, guest passwords re-hashed at their next login), then moves the Django
     tables to the schema `legacy`. The `agent` imports the OTP secrets from `db/qr`.
5. Verify: `docker compose ps` (all healthy), `docker compose logs dari agent ldap vpn`, log in,
   connect with a new VPN profile, and
   `openssl s_client -connect $SITE_DOMAIN:636 -groups X25519MLKEM768` (expects
   `Negotiated TLS1.3 group: X25519MLKEM768`).
6. Upgrade the node packages (storage nodes, then compute nodes) — see the node READMEs.
7. Later, once everything works: `db/vpn_easy_rsa` and `db/ip_addresses` are no longer used
   (archive them; then remove the `vpn_easy_rsa` mount from `compose.yml`), and the Django backup
   schema can be dropped with `DROP SCHEMA legacy CASCADE`.

### Upgrading an existing DARI 2 installation to the separate admin panel

`docker compose up -d --build --remove-orphans` (the `site-routes` service is replaced by
`host-guard`). Set `ADMIN_BIND` (internal address of the DARI host) and `ADMIN_TERMINALS` in `.env`
and remove `LDAP_ADMIN_PASSWORD` and `COMPOSE_PROFILES=sites`. Existing staff users get **no**
admin-panel access: with no admin account yet, dari logs an init token
(`docker compose logs dari | grep -i init`); create the first admin account at
`https://<ADMIN_BIND>/init` (the existing settings are kept). Old access log lines are kept;
lines of removed users are no longer deleted with the user.

Rollback: stop the stack, restore `backup-1x-db.tgz` (the LDAP config is upgraded in place) and
`backup-1x.sql`, check out the old version.

## Operations

```bash
docker compose logs -f dari agent           # API / jobs
docker compose logs -f vpn ldap caddy
docker compose exec db psql -U dari -d dari
docker compose exec db pg_dump -U dari dari > backup.sql
# LDAP as root over ldapi (no password):
docker compose exec ldap ldapsearch -Q -Y EXTERNAL -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi \
    -b ou=users,dc=example,dc=org
```

### Security updates

All images are Alpine based with floating tags. `auto-update.sh` (needs `jq` on the host) pulls
newer upstream images, rebuilds local images when the base of their final stage changed, when
Alpine packages have updates or when they are older than `AUTO_UPDATE_REBUILD_DAYS`, recreates
only changed containers and restarts `vpn`/`ldap` when their certificate is due for renewal.
Install it as a systemd timer:

```bash
sudo ./install-auto-update.sh
```

### Data (`./db`)

| path | content |
|---|---|
| `postgres_data/` | PostgreSQL |
| `ldap_data/`, `ldap_config/` | directory and `cn=config` |
| `ldap_certs/` | ML-DSA LDAP CA (+ key) and server certificate; `ca.crt` is given to nodes |
| `vpn_pki/` | VPN CA, server certificate, tls-crypt and token keys, device IP map |
| `qr/` | TOTP files for PAM (root 0400) |
| `ovpn/` | generated client profile |
| `vpn_policy/` | `servers` and `acl` for the VPN forwarding policy, `routes` for `host-guard` (written by the agent) |
| `vpn_events/` | spool of VPN connect/disconnect/auth-failure events (vpn writes, agent ingests into the access log) |
| `caddy_data/`, `caddy_config/` | Caddy certificates (public site) |
| `caddy_admin_data/`, `caddy_admin_config/` | admin site: Caddy local CA (`caddy/pki/authorities/local/root.crt`) and certificates |
| `caddy_logs/`, `caddy_admin_logs/` | access logs, rolled daily, kept 190 days |

Named volumes: `ldap_run` (ldapi socket), `vpn_run` (OpenVPN management sockets), `admin_sock`
(dari's admin listener socket, shared with caddy-admin only).

## Troubleshooting

- **VPN: `TLS handshake failed` / `no suitable key share` in the vpn log** — the client is too old
  (no ML-KEM). Update the client (OpenVPN ≥ 2.6.14/2.7 with OpenSSL ≥ 3.5).
- **VPN: authenticated but rejected (`client-connect … revoked`)** — VPN is not enabled for the user
  or was revoked; enable OTP again in the portal.
- **VPN: connected but servers unreachable** — check `db/vpn_policy/acl` contains the user and
  the server IP (server allowed groups), and `docker compose exec vpn ipset list vpn_allow`.
- **Node: `getent passwd <user>` empty** — `journalctl -t dari-client`; the user must be in one of
  the server's allowed groups; `openssl s_client -connect <dari>:636` from the node must show
  `X25519MLKEM768`.
- **LDAP account locked** after failed logins — wait 15 minutes or have an admin reset the password.
- **Site satellite** (replica stale, tunnel down, routed traffic dropped) — see
  [site/README.md](site/README.md#troubleshooting); the Sites page shows the last contact, the
  replica's contextCSN and the tunnel handshakes.

## License

The bundled font Pyeojin Gothic (`frontend/src/lib/fonts/pyeojin-gothic`) is under the SIL Open Font
License 1.1; everything else:

MIT License

Copyright (c) 2025 Level4

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
