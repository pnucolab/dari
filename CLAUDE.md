# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

DARI 2 is an IT infrastructure management system for a compute cluster: centralized user management
and approvals, an LDAP directory for Linux logins, OpenVPN access with OTP, Linux account and home
directory provisioning, compute/storage node integration (LDAP, NFS), site satellites per
building (LDAP replica + site-to-site WireGuard router) and an OAuth2/OpenID Connect SSO provider.

It is a single Rust binary `dari` + a static Svelte SPA served by Caddy. **No Python anywhere**
(not in images, not in scripts) and no Node at runtime (Node only in the SPA build stage).

## Hard rules

- **Post-quantum only** for VPN and LDAPS: TLS 1.3, groups `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024`,
  ML-DSA-65 certificates. Never add classical groups/certificates or a fallback. Node packages call
  the API with `curl --curves` restricted to ML-KEM groups.
- Never interpolate unvalidated strings into LDAP DNs/filters/ACLs, shell commands, autofs maps,
  `/etc/exports`, WireGuard configs, nftables rulesets, routes or iptables/ipset input. Usernames `^[a-z][a-z0-9]{0,30}$`,
  group names `^[a-z][a-z0-9_-]{0,30}$`, paths `^/[A-Za-z0-9._/-]+$` without `..`, IPs strict.
- `LDAP_BASE_DN` comes from env (derived from `LDAP_DOMAIN` if empty); never hardcode it.
- dari (uid 10001) has no privileges and no LDAP password; anything needing root goes through an
  agent job.
- Shell scripts are bash, must pass `shellcheck` (run via `docker run --rm -v "$PWD":/mnt -w /mnt
  koalaman/shellcheck-alpine shellcheck -x <files>`); with `set -o pipefail` never pipe into
  `grep -q` (use `<<<`).
- **Admin access is internal only**: never mount an admin/staff route on the public router
  (`api::public_router`) or expose the admin socket / admin site on a public or wildcard address;
  admin rights come only from admin accounts on the admin listener, never from `users.is_staff`.
- **NEVER read `.env`.** Use `.env.example`; for compose checks use `--env-file <test file>` and
  `config -q`.

## Architecture

### Services (compose.yml)
| service | build/image | user | notes |
|---|---|---|---|
| `db` | `postgres:18-alpine` | | `./db/postgres_data` |
| `ldap` | `ldap/` (alpine, slapd 2.6) | ldap | LDAPS :636 published; ldapi socket in named volume `ldap_run` (`/var/lib/openldap/run/ldapi`) |
| `dari` | `server/` → image `dari-server:local`, `dari serve` | 10001:10001, read_only, cap_drop ALL | public HTTP :8080 internal + **admin listener on a unix socket** `/run/dari-admin/admin.sock` (volume `admin_sock`); runs DB migrations on start; healthcheck `/usr/local/bin/dari healthcheck` |
| `agent` | same image, `dari agent` | root, caps CHOWN/DAC_OVERRIDE/FOWNER only | `/dari-home`, `/etc/skel:ro`, `/archive`, `/etc/qr`, `/vpn_policy`, `/var/spool/dari-vpn` (VPN events), `ldap_run`, `vpn_run` |
| `vpn` | `vpn/` (alpine, OpenVPN 2.7) | drops to nobody | :1194 udp+tcp; NET_ADMIN, /dev/net/tun |
| `caddy` | `web/Dockerfile` (context repo root) → `dari-web:local` | | public 80/443; SPA in `/srv/www`; proxies `/api/*`, `/oauth/*`, `/.well-known/*`, `/health` to `dari:8080`; `/admin*`, `/init*` → 404; `admin off` |
| `caddy-admin` | same web image, entrypoint `caddy-admin-start` (`caddy/admin-start.sh` → `caddy/Caddyfile.admin`) | host network, NET_BIND_SERVICE only | admin site on exactly the `ADMIN_BIND` addresses, `tls internal` (IP SANs), h1/h2; `/api/*` → `unix//run/dari-admin/admin.sock`; own data/log dirs |
| `host-guard` | server image, `dari host-guard` | root, NET_ADMIN only, host network | nftables `inet dari_guard`: admin ports only from `ADMIN_TERMINALS` (ip / ip+mac, input hook), LDAPS 636 only from `LDAPS_ALLOWED` if set (prerouting −300); plus the site routes (`/vpn_policy/routes`, `proto 222`) |

Satellites (`site/compose.yml`, one per building): `ldap` (`LDAP_ROLE=consumer`, read-only syncrepl
replica, own ML-DSA cert for `SATELLITE_IP`) + `site` (`dari site`, host network, root with
NET_ADMIN; image has `ip`, `wg`, `nft`).

Removed in v2: backend (Django), celery_worker, celery_beat, rabbitmq, frontend (Node SSR).

### Key integration points
1. **LDAP access**: dari and agent use `ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi` with SASL
   EXTERNAL; ACL `{0}` on `cn=config` and the mdb DB grants `manage` to
   `gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth` and `gidNumber=10001+uidNumber=10001,…`.
   dari regenerates the remaining mdb ACLs (per-node read access by `cn=node-<id>,ou=nodes` +
   `peername.ip`). Password checks = simple bind as the user (empty password rejected).
   Guests (`users.kind='guest'`, `guest<N>`, no Linux account) live in `ou=guests` as
   `inetOrgPerson` only (never visible to nodes); their `userPassword` = `{ARGON2}` +
   `users.password_hash` (DB is authoritative; `common::sync_guest_ldap` mirrors it on every
   password write / email change / (de)activation, `ldapsync::sync_guests` at `serve` start and
   resync). ACL rule `{1}` makes guest passwords bind-only (no self-write).
2. **Password hashes**: `{ARGON2}` (argon2id, computed in Rust); old `{SSHA}` still verifies and is
   re-hashed on portal login. ppolicy default policy `cn=default,ou=policies,<base>` (10 failures →
   15 min lock). **Deactivation = `pwdAccountLockedTime: 000001010000Z`**; reactivation deletes it.
3. **Jobs**: table `jobs` (queues `serve`/`agent`, `FOR UPDATE SKIP LOCKED`, `NOTIFY dari_jobs`).
   Agent job kinds: `home.provision`, `home.rename`, `home.archive_remove`, `home.transfer`,
   `vpn.write_secret`, `vpn.revoke`, `vpn.policy_sync`, `lifecycle.daily`, `totp.import`.
   Home ops go through `nodeops::enqueue_home`: agent job when no dari-home server is set, otherwise
   a node op for that storage server (self-contained payload incl. `home_root`).
   **Node ops** (table `node_ops`, trigger `NOTIFY dari_node_ops '<server id>'`, executed by
   `dari-node ops` on the node): `nfs.chown|chgrp|chmod|rm|takeover|fixperm` (storage),
   `home.provision|rename|archive_remove|transfer` (dari-home storage), `apt.install|remove`
   (compute). `GET /api/node/ops/next?wait=25` (long poll; serve forwards NOTIFYs to waiters via a
   broadcast channel), `POST /api/node/ops/result`; stale `running` ops (>15 min) re-queued once,
   then failed (`nodeops::maintenance`).
4. **VPN**: auth-pam plugin → PAM (`vpn/pam.d/openvpn`): `pam_exec` `vpn/scripts/ldap-auth.sh`
   (ldapwhoami bind as `cn=<user>,ou=users`, on rc 49/32 retried as `cn=<user>,ou=guests`, over
   ldapi) + `pam_google_authenticator` (`/etc/qr/<user>`, root
   0400, written by the agent). `client-connect.sh` rejects users without `/etc/qr/<cn>` (also on
   session-token reconnects) and assigns fixed per-device IPs. Agent kills sessions via the
   management sockets `/run/openvpn/{udp,tcp}.sock` (volume `vpn_run`).
5. **VPN forwarding policy**: `vpn/scripts/policy.sh` (root loop, 5 s) builds ipsets
   `dari_servers` (from `/vpn_policy/servers`, MASQUERADE) and `vpn_allow` (client IP, server IP
   pairs from the status files + `/vpn_policy/acl` lines `username ip`); FORWARD drops all other
   new flows from `tun+`. The VPN name of a user is the Linux username, for guests without one the
   guest ID (`api::common::vpn_name` / `VPN_NAME_SQL`); guests reach only servers without group
   restriction.
6. **Nodes**: `client/` and `storage-node/` Debian packages call `GET /api/node/config`,
   `POST /api/node/ldap-credential`, `GET /api/storage/config`, the node ops and nfssudo endpoints
   with `Authorization: Bearer <key>` (`POST /api/node/wireguard` → 410 `gone` since Phase 4).
   Node config carries `ldap_uris` (own site's replica first, then central), `ldap_ca_pem` (central
   CA + replica CA) and `routes` (`{subnet, via}`: other active sites via the own satellite).
   **Sites** (`sites`, `servers.site_id/nfs_ip`): addresses are always the NFS IP; cross-site NFS is
   routed (no NAT) through the satellites. All addressing/visibility lives in `topology.rs` (one
   rule for node config, storage exports, per-user home exports and nfssudo path mapping). NFS is
   `sec=sys,root_squash`.
10. **Site satellites** (`api/sites.rs`, `site/`): admin `/api/sites`, `POST|DELETE /api/site`
   (create returns the `api_key` once), `/api/site/rotate-key`; satellite (Bearer site key, CSRF
   exempt) `GET /api/site/config`, `POST /api/site/register` (WireGuard key, replica CA, endpoint,
   satellite IP), `POST /api/site/heartbeat` (contextCSN, handshakes). Replication account
   `cn=site-<id>,ou=sites` (password issued on config fetch, encrypted in `sites.ldap_password_enc`,
   NULL after key rotation); central ACLs (`acl::AclFor::Central`) give `ou=sites` read on
   `ou=users|groups|nodes|policies` only; replicas get `AclFor::Replica` rules for their site's
   nodes (peername = NFS IP). Site PSKs in `site_psks`. `dari site` (`src/site/`): polls config,
   writes `olcSyncrepl` (PQ `tls_ecname`, `tls_reqcert=demand`, central CA) and `olcAccess` over
   ldapi, WireGuard `dari-site` (`wg syncconf`), routes `proto 222`, nftables table
   `inet dari_site` (2049 + ICMP + `site_forward_ports`, `central_nfs_ip` any port, MSS clamp, no
   NAT); keeps the last good config. Provider slapd loads `syncprov`; `olcTLSVerifyClient never`
   (consumers present their own server cert). The agent's `vpn.policy_sync` also writes
   `/vpn_policy/routes` (`<subnet> <satellite ip>` for the central host's site).
7. **Client IP**: Caddy sets `X-Forwarded-For` to `{client_ip}`; dari trusts it only from
   `TRUSTED_PROXIES` (default `caddy`).
8. **CSRF**: every non-GET `/api/*` request needs header `X-DARI-CSRF: 1` and, if present, an
   `Origin` equal to `PUBLIC_URL`.
9. **Labs**: lab = linux group, lab admins = `group_admins`. `labadm.rs` keeps LDAP posixGroups
   `labadm-<lab>` (gid from `LABADM_GID_RANGE`, default 90000–99999, in `linux_groups.labadm_gid`, memberUid = admins' Linux names) in
   sync on groupadmin changes, group rename/delete, user rename/removal/transfer, resync and serve
   start. Regular group names must not start with `labadm-`. Node ACLs show `labadm-<lab>` with
   `<lab>`. `servers.lab_group_id` = owner lab (compute; must be an allowed group) → node writes
   sudoers for `%labadm-<lab>`. nfssudo (`api/node.rs`): `POST /api/node/nfssudo/auth` (LDAP bind,
   5-min grant in `nfssudo_sessions`), `POST/GET /api/node/nfssudo/op`, `GET /api/node/nfssudo/log`;
   allowed gids = admin labs ∩ owner lab (ceiling); no staff bypass; guests never.
   Audit lines: `logs.service = 'LabAdmin'` with `logs.lab_ids` (`db::add_lab_log`);
   `POST /api/node/audit` (owner-lab sudo). Package requests: `api/lab.rs` (`/api/package-requests*`,
   `/api/lab/mine`, `/api/lab/activity`), approval enqueues `apt.<action>`.

11. **Admin panel (Phase 5)**: two routers. `api::public_router` (LISTEN) has **no** admin route
   (404, also `405`s are mapped to 404); `api::admin_router` + `dari_oidc::admin_router` (clients)
   are served only on the admin unix socket (`web::admin_app`): layers `admin::edge` (client IP =
   right-most `X-Forwarded-For` from caddy-admin must be loopback or an `ADMIN_TERMINALS` IP, else
   404; CSRF against the admin origins), `admin::session_layer` (cookie `__Host-dari_admin`, table
   `admin_sessions`, 8 h absolute / 30 min idle), `admin::audit_layer` (every non-GET → `logs`
   service `Admin` with admin name + IP). Extractors: `Admin` (admin account, admin listener only),
   `Viewer` (shared handlers: groups list/update, package-request list, lab activity — admin sees
   all, portal user only their scope). **Admin accounts** (`admin_accounts`) are not users: argon2id
   password, mandatory TOTP (`AAD dari:admin-totp`, enrolled at first login via
   `admin_mfa_enroll`), 5 failures → 15 min lock, `must_change_password` after creation/reset by
   another admin. `users.is_staff` grants nothing any more (column kept; still used for the
   non-expiry of staff portal accounts and approval mails). `/api/init` (admin listener, INIT_TOKEN,
   while `admin_accounts` is empty) creates only the first admin account (+ settings on a fresh
   install). Access log `logs` (`actor`, `ip`, `failure`; `user_id` nullable, `ON DELETE SET NULL`),
   retention `log_retention_days` (≥ 190), reviewed via `GET /api/admin/access-logs` (JSON/CSV).
   VPN events: vpn scripts append `<epoch> <connect|disconnect|auth_fail> <name> <ip> <vpn_ip>
   <proto>` to `/var/spool/dari-vpn/events`; `agent::events` renames + ingests every 10 s.

### Data flow
- **Registration**: `/api/register` → users row + LDAP entry (`{ARGON2}`) → agent job
  `home.provision` (copy `/etc/skel`, chown, 0750). Requires the system to be initialized.
- **Login**: `POST /api/login` → regular users: LDAP bind; guests: DB argon2id/pbkdf2 hash (pbkdf2
  re-hashed to argon2id, then mirrored to `ou=guests`) → cookie `dari_session` (DB stores SHA-256
  of the token).
- **SSO**: OIDC access requires an active account with `email_verified || is_guest` (guests are
  admin-vetted; claim `dari_guest: true`, no groups); admin-entered guest e-mails are marked verified.
- **VPN enable**: `POST /api/qr` → secret encrypted in DB (`SECRET_KEY` → HKDF → XChaCha20-Poly1305)
  → agent `vpn.write_secret` writes `/etc/qr/<user>`.
- **Home preflight**: when homes are local (no `dari_home_server`), the agent creates a test file in
  `HOME_ROOT` and fchowns it to 70000:70000 at start; EINVAL/EPERM → ERROR `HOME_ROOT cannot hold
  uids >= 70000 …` (unprivileged LXC with a 65536 uid map), and `home.provision` failures carry
  the same hint (`agent::home::UID_MAP_HINT`). `ldap/start.sh` caps `ulimit -n` at 65536 (slapd
  crashes with RLIMIT_NOFILE ≈ 1e9); compose sets `ulimits.nofile` too.
- **Lifecycle**: `lifecycle.daily` at 00:00 Asia/Seoul: deactivate expired (LDAP lock + VPN revoke +
  sessions), remove after `date_removal` (archive home to `/archive`, delete LDAP entry and user).

## Code layout

### `server/` (Rust workspace; image built from `server/Dockerfile`)
- `crates/dari/src/main.rs` — subcommands `serve`, `agent`, `migrate`, `healthcheck`, `site`,
  `site-routes`, `host-guard` (`hostguard.rs`; `admin_net.rs` parses `ADMIN_BIND`/`ADMIN_TERMINALS`/
  `ADMIN_HOSTNAMES`/`LDAPS_ALLOWED`, fail closed)
- `api/` — REST handlers (same paths/JSON shapes as the old Django API, see the plan; `api/admin.rs`
  admin login/TOTP/accounts/access logs), `web/` — sessions (`session.rs` portal, `admin.rs` admin
  listener), CSRF, rate limits, client IP, param merging (query + JSON body)
- `ldap.rs`, `ldapsync.rs`, `acl.rs` — LDAP over ldapi, resync, ACL builder
- `topology.rs` (sites, addressing, export visibility, nfssudo path mapping), `labadm.rs`,
  `nodeops.rs` (node ops queue), `api/node.rs` (node ops, nfssudo, audit), `api/lab.rs` (lab page,
  package requests); sites + satellite API in `api/sites.rs`; satellite runtime in `site/`
  (`config.rs` validation/rendering, `net.rs` ip/wg/nft via execve, `http.rs` PQ-only rustls)
- `agent/` — privileged job runner (`home.rs`, `vpn.rs`, `events.rs` VPN event ingest); `jobs.rs` — queue
- `legacy.rs` — one-time import of the Django tables (moved to schema `legacy` afterwards)
- `crypto.rs`, `totp.rs`, `validate.rs`, `mail.rs`, `config.rs` (env vars)
- `crates/dari-node/` — node helper binary (`nfssudo`, `dari-node ops|labd|sudo-forward`), built
  by the node packages; `server/Dockerfile` builds only `-p dari`
- `crates/dari-oidc/` — OAuth2/OIDC provider (authorize, token, keys, discovery); keep the public
  API of `lib.rs`/`identity.rs` stable (`router()` = `provider_router()` + `admin_router()`; dari
  mounts them on different listeners, the admin one with `oidc_glue::AdminIdentity`)
- Migrations: `crates/*/migrations/*.sql` (sqlx, embedded)

### `frontend/` (SvelteKit, adapter-static SPA)
- Builds to `frontend/build` + `build/csp-script-hashes.txt` (hash of the inline boot script; the web
  image puts it into the CSP `script-src`). No SSR, no server load functions.
- API calls send `X-DARI-CSRF: 1`, JSON bodies, `credentials: 'same-origin'`.
- Routes: `(nonadmin)/` user pages, `admin/` (incl. OAuth clients; only usable on the admin origin,
  detected via `GET /api/admin/me`), `init` (admin origin), `login` (`?next=` only
  `/oauth/authorize…`), `mfa`, `consent`, `register`, `forgot-password`, `reset-password`,
  `verify-email`.

### Infrastructure
- `ldap/start.sh` — ML-DSA-65 CA/cert (renewal, replaces classical certs), first bootstrap, then an
  **idempotent upgrade** of cn=config and the tree on every start (via a private ldapi socket before
  the public listeners open). `ldap/bootstrap/*.ldif.in` — templates (envsubst).
- `vpn/scripts/` — `start.sh` (PKI with openssl, subnets, profile, firewall, servers),
  `netcalc.sh` (IPv4 math in bash), `ldap-auth.sh`, `client-connect.sh`, `policy.sh`.
  `vpn/server.conf` is the UDP config; the TCP config is derived by `sed` in `start.sh`.
- `web/Dockerfile` (+ `web/Dockerfile.dockerignore`, context = repo root), `caddy/Caddyfile`
  (public), `caddy/Caddyfile.admin` + `caddy/admin-start.sh` (admin site; validates `ADMIN_BIND`/
  `ADMIN_HOSTNAMES`) — baked into the image; CSP snippet `/etc/caddy/csp.caddy` generated at build.
- `scripts/port-check.sh` — compares listening sockets with the expected published ports.
- `client/`, `storage-node/` — Debian packages (`build.sh`); shared helpers in
  `client/pkg/usr/lib/dari/client/common.sh` (copied into the storage package at build).
- `auto-update.sh` / `install-auto-update.sh` — host security updates (bash + jq + Go templates).

## Development Commands

```bash
cp .env.example .env                               # then fill in secrets (openssl rand -base64 48)
docker compose -f compose-dev.yml up --build       # http://localhost:8080 (through Caddy)
docker compose up -d --build                       # production
docker compose logs -f dari agent ldap vpn caddy

cd server && cargo test                            # Rust unit/integration tests
cd server && cargo run -p dari -- migrate          # needs DB_* env
cd frontend && pnpm install && pnpm run dev        # SPA dev server, proxies to http://localhost:8080
cd frontend && pnpm run build && pnpm run check

docker compose exec db psql -U dari -d dari
docker compose exec ldap ldapsearch -Q -Y EXTERNAL -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi -b <base>
client/build.sh; storage-node/build.sh       # .deb packages (dpkg-deb)
```

Useful checks after infra changes:
```bash
echo Q | openssl s_client -connect <host>:636 -groups X25519MLKEM768   # LDAPS: Negotiated TLS1.3 group
echo Q | openssl s_client -connect <host>:636 -groups X25519            # must fail (no classical)
docker compose exec vpn ipset list vpn_allow
```

## Important Configuration

### Environment (see `.env.example`)
dari reads: `DB_HOST/PORT/NAME/USER/PASSWORD`, `SECRET_KEY` (≥ 32 chars, required), `PUBLIC_URL`
(default `https://$SITE_DOMAIN`, OIDC issuer and CSRF origin), `SITE_DOMAIN`, `LISTEN`,
`TRUSTED_PROXIES`, `INIT_TOKEN`, `LDAP_BASE_DN`/`LDAP_DOMAIN`, `LDAP_URI`, `LDAP_PUBLIC_URI`,
`LDAP_CA_FILE` (`/etc/openldap/certs/ca.crt`, bind-mounted read-only from `db/ldap_certs`),
`EMAIL_*`, `WG_SUBNET`, `WG_PORT`, `HOME_ROOT=/dari-home`, `SKEL_DIR`, `QR_DIR=/etc/qr`,
`ARCHIVE_DIR=/archive`, `VPN_POLICY_DIR=/vpn_policy`, `VPN_MGMT_DIR=/run/openvpn`,
`OVPN_PROFILE=/etc/ovpn/client.ovpn`, `VPN_EVENTS_DIR=/var/spool/dari-vpn`, `ADMIN_SOCKET`
(`/run/dari-admin/admin.sock`), `ADMIN_BIND` (list `ip[:port]`, default `127.0.0.1:9443`, no
wildcard; → CSRF origins `https://<bind>`, `https://localhost:<port>` for loopback),
`ADMIN_HOSTNAMES`, `ADMIN_TERMINALS` (≤ 256 `ip` / `ip@mac`; invalid → refuse to start), `TZ`,
`RUST_LOG`.
ldap: `LDAP_CERT_RENEW_DAYS` (no rootdn password any more: `olcRootPW` is removed on start;
`LDAP_ADMIN_PASSWORD` unused),
`LDAP_ROLE` (`provider` default | `consumer` on satellites), `LDAP_TLS_VERIFY_CLIENT` (`never`|`allow`).
`dari site`: `DARI_URL` (https), `SITE_KEY`/`SITE_KEY_FILE`, `DARI_CA_FILE`, `SATELLITE_IP`,
`SITE_ENDPOINT`, `STATE_DIR`, `REPLICA_DIR`, `REPLICA_CA_FILE`, `LDAP_URI`, `SITE_POLL_SECS` (60).
`dari site-routes` / `dari host-guard`: `ROUTES_FILE` (`/vpn_policy/routes`); host-guard also
`ADMIN_BIND`, `ADMIN_TERMINALS`, `LDAPS_ALLOWED`.
caddy-admin: `ADMIN_BIND`, `ADMIN_HOSTNAMES`.
vpn: `VPN_SUBNET`, `VPN_PUSH_ROUTES`, `VPN_NAT_HOSTS`, `VPN_SESSION_LIFETIME` (43200),
`VPN_SESSION_RENEWAL` (3600), `VPN_MAX_DEVICES` (5), `VPN_CERT_RENEW_DAYS`.
caddy: `SITE_DOMAIN`, `SITE_ALIASES`, `CADDY_GLOBAL_OPTIONS`, `CADDY_TRUSTED_PROXIES`.

### Settings keys (table `settings`)
`dari_home_server` (storage server id), `dari_home_root` (export root of homes, default
`/dari-home`), `wg_mtu` (optional, 1280–8920, MTU of the satellites' `dari-site`, default 1420),
`central_nfs_ip` (DARI host's address on a site network; any port between sites),
`site_forward_ports` (extra TCP ports routed between sites, e.g. `22,8888`; never 2049),
`log_retention_days` (access log, default 400, min 190), plus branding/SMTP/defaults.

### LDAP layout
- `ou=users` (`cn=<user>`, posixAccount + inetOrgPerson, uid/gid ≥ 70000), `ou=guests`
  (`cn=guest<N>`, inetOrgPerson only: VPN binds of guests, invisible to nodes), `ou=groups`
  (posixGroup, `memberUid`; also `labadm-<lab>` with a gid from `LABADM_GID_RANGE`), `ou=nodes` (`cn=node-<server id>` service accounts),
  `ou=policies` (`cn=default` ppolicy), `ou=sites` (`cn=site-<id>` replication accounts; not
  replicated, like `ou=guests`)
- Limits: unlimited size for the peercred identities, `ou=nodes` and `ou=sites` (frontend default 500)
- `olcPasswordHash {ARGON2}`; modules `back_mdb`, `ppolicy`, `argon2`, `syncprov` (provider);
  index `entryCSN`, `entryUUID`

### Volumes (`./db`, named volumes)
`postgres_data/`, `ldap_data/`, `ldap_config/`, `ldap_certs/` (CA key never leaves the ldap
container; only `ca.crt` is mounted into dari), `vpn_pki/` (ML-DSA PKI, tls-crypt, token key,
`ipmap/`), `vpn_easy_rsa/` (v1 PKI, read-only, only for the one-time IP-map migration), `qr/`,
`ovpn/`, `vpn_policy/` (`servers`, `acl`, `routes`), `vpn_events/` (VPN event spool),
`caddy_data/`, `caddy_config/`, `caddy_logs/`, `caddy_admin_data/` (admin local CA),
`caddy_admin_config/`, `caddy_admin_logs/`; named `ldap_run`, `vpn_run`, `admin_sock`.
Homes: `/mnt/dari-home/<user>` (dev `./dari-home`), archives `/mnt/archive` (dev `./archive`).

### Client / node requirements
VPN clients: OpenVPN ≥ 2.6.14 / 2.7 with OpenSSL ≥ 3.5 (profile has no `tls-groups`). Nodes: Debian
13 / Ubuntu 26.04+ use libldap + curl on OpenSSL 3.5 (`transport` native); older systems use the
static dari-node (`dari-node api`, `dari-ldap-relay.service` = `dari-node ldap-relay`; transport relay).
LDAPS client certificates: node CA (ML-DSA-65) in `settings` (`node_ca_key`, `node_ca_cert`, created
by the ACL job, which also sets slapd's `olcTLSCACertificate`); `POST /api/node/client-cert` signs a
7-day `CN=node-<id>` cert for the node's own key (`dari-node client-cert`, renewed at < 5 days).
`LDAP_TLS_VERIFY_CLIENT` (ldap container): allow (default) | demand (no cert, no LDAPS) | never.
Login records: PAM profile `dari-login` → `/usr/lib/dari/login-event` → `/var/spool/dari/logins` →
`POST /api/node/logins` (service `Linux` in logs).

## Testing

- Rust: `cargo test` (validation, password policy, PKCE, token hashing, ACL builder, legacy pbkdf2,
  TOTP file format, OIDC flow, router split public/admin, terminals/binds parsing, admin session
  expiry, host-guard ruleset).
- Infra: build `ldap`/`vpn` images and run handshake tests (`openssl s_client`, an OpenVPN client
  container with `--tls-groups X25519` must be refused); shellcheck all scripts.
- Satellites: docker e2e with the central stack + two satellites (privileged containers on
  separate bridges). On Docker ≥ 28 with `br_netfilter`, raw `PREROUTING` "direct access" drops
  hit routed traffic to Docker-assigned container IPs: test site-to-site traffic between addresses
  Docker does not manage.
