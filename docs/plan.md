# DARI 2 — Rust / Python-free / Post-Quantum cutover (single cutover, branch `rust-cutover`)

Decisions (made by the user):
- Single Rust binary `dari` (axum) replaces Django + Ninja + allauth + Celery + RabbitMQ + Node SSR.
- Web UI: existing Svelte UI built as a **static SPA** (adapter-static), served by Caddy. No Node at runtime.
- DB: **PostgreSQL kept**. New clean schema; one-time import from the Django tables (in place, same DB).
- **PQ only** for VPN and LDAPS: ML-KEM hybrid groups only, ML-DSA-65 certificates. No classical fallback.
- DARI is also an **OAuth2/OIDC SSO provider** (in addition to LDAP). Reference implementation to follow
  for style/structure: `/home/parkj/kasra-pass/sso` (Rust, axum 0.8, sqlx, jsonwebtoken, argon2, totp-rs,
  governor, lettre, askama). Read it, reuse its patterns, do NOT copy its bugs blindly.
- **Use the latest versions** of every crate / npm package / base image (checked 2026-12-12):
  axum 0.8.9, axum-extra 0.12.6, tokio 1.54, tower 0.5.3, tower-http 0.7.1, sqlx 0.9.1, serde 1.0.230,
  serde_json 1.0.157, argon2 0.6, pbkdf2 0.13, sha2 0.11, hmac 0.13, rand 0.10, base64 0.23, hex 0.4,
  subtle 2.6, chrono 0.4.46, uuid 1.29, tracing 0.1.44, tracing-subscriber 0.3.23, ldap3 0.12.1,
  lettre 0.11.26, jsonwebtoken 12, rsa 0.10, totp-rs 6, qrcodegen 1.8, governor 0.10.4, ipnet 2.12,
  chacha20poly1305 0.11, reqwest 0.13, url 2.5.9, thiserror 2, anyhow 1, clap 4.6, time 0.3.55.
  (Re-check with `cargo search <crate> --limit 1` if unsure; API changes between majors are expected —
  read the crate docs in ~/.cargo/registry/src after `cargo fetch` instead of guessing.)
  Images: rust:alpine (latest), alpine:3 (OpenSSL 3.5.10, OpenVPN 2.7.10, OpenLDAP 2.6.15), caddy:2-alpine
  (2.11.2), postgres:18-alpine, node:24-alpine (build stage only).

Verified facts (container tests, 2026-12-12):
- `python-ldap` `conn.bind()` is async → old `authenticate_user()` accepted any password. (fixed by rewrite)
- OpenVPN 2.7.10/OpenSSL 3.5.10: ML-DSA-65 certs + `tls-groups X25519MLKEM768` work; a classical-only
  client is refused.
- slapd 2.6.15: ML-DSA-65 cert + `TLSECName X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024` +
  `TLSProtocolMin 3.4` work.
- Debian 13 / Ubuntu 26.04 `libldap` links OpenSSL 3.5 → stock nslcd/ldap-utils connect to the PQ-only
  LDAPS server. Ubuntu 24.04 (GnuTLS 3.8.3) cannot → compute/storage nodes require Debian 13+/Ubuntu 26.04+.
- GnuTLS (Debian 13, Ubuntu 26.04) has **no ML-KEM** → NFS-over-TLS (tlshd) cannot be PQ. NFS goes over
  **WireGuard with per-peer 256-bit PSK** (PSK makes the tunnel quantum-resistant), PSKs delivered over
  ML-KEM TLS from the DARI API.
- Caddy 2.11.2 negotiates X25519MLKEM768 by default. Public web cert stays ECDSA (browsers have no ML-DSA).
- OIDC ID tokens: signed RS256 (no RP supports ML-DSA JOSE yet). Transport is PQ.

## Target topology (compose)

| service | image | runs as | mounts | notes |
|---|---|---|---|---|
| db | postgres:18-alpine | postgres | ./db/postgres_data | unchanged |
| ldap | ./ldap (alpine) | ldap | ldap_data, ldap_config, ldap_certs, `ldap_run` (ldapi socket) | PQ-only LDAPS :636 published; ldapi for local clients |
| dari | ./server (static musl binary, FROM scratch/alpine) `dari serve` | uid 10001, read-only rootfs, no caps | `ldap_run` | HTTP :8080 internal only |
| agent | same image `dari agent` | root, cap_drop ALL + CHOWN, DAC_OVERRIDE, FOWNER | /mnt/dari-home, /etc/skel:ro, ./db/qr, /mnt/archive, `ldap_run`, `vpn_run`, ./db/vpn_policy | privileged FS + VPN ops |
| vpn | ./vpn (alpine, no python) | openvpn drops to nobody | ./db/vpn_pki, ./db/qr:ro, ./db/ovpn, `ldap_run`, `vpn_run`, ./db/vpn_policy:ro | PQ-only |
| caddy (web) | ./web (node build stage → caddy:2-alpine) | | caddy_data/config | serves SPA from /srv/www, proxies `/api/*`, `/oauth/*`, `/.well-known/*` → dari:8080 |

Removed: backend, celery_worker, celery_beat, rabbitmq, frontend (Node runtime). Python removed everywhere
(backend/, vpn/scripts/*.py, auto-update.sh inline python). Delete `backend/` at the end.

## LDAP access from dari / agent / vpn
- Over **ldapi** socket in shared volume `ldap_run` (`ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi`).
- dari (uid 10001) and agent (uid 0) bind with **SASL EXTERNAL** (peercred). Bootstrap ACLs grant
  `manage` to `gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth` and
  `gidNumber=10001+uidNumber=10001,cn=peercred,cn=external,cn=auth` on both `cn=config` and the mdb DB.
  → no LDAP admin password in dari at all. LDAP_ADMIN_PASSWORD only used by ldap bootstrap (rootpw), may
  be removed from dari's env.
- User password checks: **simple bind as the user** over ldapi, synchronous, empty password rejected.
- Password hashes: `{ARGON2}` (argon2id, PHC string) computed in Rust; slapd loads the argon2 module
  (Alpine `openldap-passwd-argon2`) and `olcPasswordHash: {ARGON2}`. Existing `{SSHA}` hashes still verify;
  on successful portal login re-hash to `{ARGON2}`.
- **ppolicy overlay** (Alpine `openldap-overlay-ppolicy`): default policy `cn=default,ou=policies,<base>`:
  pwdAttribute userPassword, pwdMaxFailure 10, pwdLockout TRUE, pwdLockoutDuration 900,
  pwdFailureCountInterval 900. **Deactivation = `pwdAccountLockedTime: 000001010000Z`** (permanent lock:
  blocks SSH/VPN/portal binds). Re-activation deletes it. Removal (after 6 months) deletes the entry.
- Compute nodes bind with a **per-node service DN** `cn=node-<server_id>,ou=nodes,<base>` (random 32-byte
  password delivered once via the node API, stored {ARGON2}). ACLs (regenerated by dari):
  `{0} to * by peercred(0) manage by peercred(10001) manage by * break`
  `{1} to attrs=userPassword,shadowLastChange,pwdAccountLockedTime by self =w by anonymous auth by * none`
  per restricted server: `to dn.subtree="ou=users,<base>" filter=(|(uid=a)(uid=b)) by dn.exact="cn=node-N,ou=nodes,<base>" peername.ip=<ip> read by * break` (+ same for ou=groups with cn filter)
  unrestricted servers: `to dn.subtree="ou=users,…" by dn.exact=… peername.ip=… read …` (one `by` per node)
  `to dn.base="<base>" by users search by * none` / `to * by * none` default deny.
  Every username/group name placed into an ACL or DN MUST pass `^[a-z][a-z0-9]{0,30}$` (group names:
  `^[a-z][a-z0-9_-]{0,30}$`) — never interpolate unvalidated strings. Use proper filter/DN escaping anyway.

## Database (new schema, sqlx migrations embedded, `dari migrate` and auto on `serve` start)
Tables (snake_case, bigint ids):
- users(id, username unique, email unique-ci, name, sta text, kind text check in ('regular','guest'),
  is_active, is_staff, is_superuser, is_groupadmin, email_verified bool, password_hash text null (guests
  only, argon2id PHC), date_joined timestamptz, last_login timestamptz, date_expire date, date_removal date)
- guest_info(user_id pk fk, institute, date_of_birth date, mobile, reference)
- linux_groups(id, name unique, gid int unique)
- linux_group_members(group_id fk, username text, pk(group_id, username))   -- normalized members
- linux_accounts(user_id unique fk, username unique, uid int unique, group_id fk null, shell)
- group_admins(user_id fk, group_id fk, pk(user_id, group_id))
- vpn(user_id pk fk, totp_secret_enc bytea, created_at)          -- secret encrypted (see crypto)
- servers(id, domainname, ip inet, port int null, visible bool, server_type text check ('compute','storage'),
  api_key_hash bytea unique (sha256 of key), ldap_bind_set bool, wg_public_key text null, wg_address inet null)
- server_allowed_groups(server_id, group_id)
- nfs_shares(id, name unique, server_ip inet, export_path text, mount_point text)
- nfs_share_groups(share_id, group_id), nfs_share_servers(share_id, server_id)
- wg_psks(server_a, server_b, psk_enc bytea, pk(server_a, server_b))  -- per pair, a<b
- settings(key pk, value)                                         -- old "Default"
- logs(id, user_id fk cascade, service, content, created_at)
- sessions(id_hash bytea pk (sha256 of token), user_id, created_at, expires_at, last_seen_at, ip inet,
  user_agent, mfa_at timestamptz null)
- user_tokens(id_hash bytea pk, user_id, purpose text ('verify_email','reset_password'), expires_at,
  used_at null)                                                   -- single-use
- jobs(id, queue text ('serve','agent'), kind text, payload jsonb, run_at, attempts int, last_error,
  locked_until, done_at)   -- `FOR UPDATE SKIP LOCKED`, `NOTIFY dari_jobs`
- oauth_clients(id, client_id unique, secret_hash bytea null (public clients), name, redirect_uris text[],
  post_logout_redirect_uris text[], is_public bool, require_mfa bool, skip_consent bool,
  allowed_groups bigint[] null, api_scopes bigint[], self_registered bool, created_at)
- oauth_scopes(id, scope unique, name, audience, allowed_groups bigint[] null, self_registration bool, created_at)
  -- permissions of other applications' APIs; granted ones make the access token a JWT for `audience`
- oauth_codes(code_hash pk, client_id, user_id, redirect_uri, scope, nonce, code_challenge,
  code_challenge_method, auth_time, expires_at, used_at)
- oauth_tokens(token_hash pk, kind ('access','refresh'), client_id, user_id, scope, expires_at,
  revoked_at, parent_hash null, audience null)   -- opaque access + refresh tokens (refresh rotation, reuse detection)
- oauth_consents(user_id, client_id, scope, granted_at)
- signing_keys(kid pk, alg, private_der_enc bytea, public_jwk jsonb, created_at, active bool)

Legacy import (`dari migrate`, automatic, idempotent): if table `auth_user` exists and `users` is empty,
import everything in ONE transaction from Django tables (`auth_user`, `account_emailaddress`,
`dariauth_profile`, `dariauth_guestinfo`, `dariauth_vpninfo`, `dariauth_linuxinfo`, `dariauth_linuxgroup`
(split `members` CSV, drop invalid names with a warning), `dariauth_groupadmin`, `dariauth_server` (+ M2M
`dariauth_server_allowed_groups`), `dariauth_nfsshare` (+ M2Ms), `dariauth_default`, `dariauth_log`),
keep ids. Server api keys: store sha256 of the existing UUID string (hyphenated lowercase) so installed
nodes keep working. Regular users: drop Django password hashes (LDAP is the only source). Guests: keep
Django `pbkdf2_sha256$iter$salt$b64` in password_hash; verify with pbkdf2 and re-hash to argon2id on
login. Then `CREATE SCHEMA legacy` and move all Django tables there (backup). Sessions are not migrated.
TOTP secrets are imported by the agent from `/etc/qr/<user>` files (first line) into `vpn.totp_secret_enc`.

## Crypto
- SECRET_KEY (≥32 bytes random, required, no default) → HKDF-SHA256 → separate subkeys:
  `secretbox` (XChaCha20-Poly1305 for totp secrets, wg psks, signing keys), `token-hmac` if needed.
- Session tokens, email/reset tokens, OAuth codes/tokens: 32 random bytes, base64url; DB stores SHA-256.
- Passwords: argon2id m=19456 KiB, t=2, p=1 (OWASP) — LDAP `{ARGON2}` + guest hashes.
- TOTP: RFC 6238 SHA1/30s/6 digits (Google Authenticator compatible), ±1 step, reuse rejected (store last
  used step per user in memory or DB for SSO MFA).

## HTTP API (dari serve) — contract shared by backend + SPA
Base: same paths as old `backend/backend/api.py` under `/api/` with the **same parameter names and the same
JSON response shapes**, except the changes below. Parameters: handlers accept parameters from the query
string AND/OR a JSON body (merged; body wins), so the old query-style calls keep working. The SPA sends JSON.
Errors: `{ "error": "<code>" }` with proper status. Never return internal error text.

Changes vs. old API:
1. Auth/session: `POST /api/login {id, pw, agree}` sets cookie `dari_session` (HttpOnly, Secure, SameSite=Lax,
   Path=/, Max-Age 14d, sliding) and returns `{success:true}`. `POST /api/logout`. `/api/csrftoken` removed.
2. CSRF: every non-GET/HEAD `/api/*` request must carry header `X-DARI-CSRF: 1`; if an `Origin` header is
   present it must equal PUBLIC_URL origin. Otherwise 403 `{error:"csrf"}`.
3. Rate limits (governor, keyed by client IP from Caddy's `X-Forwarded-For` only when the peer is a trusted
   proxy, and by username): login 10/min/IP + 5/min/username, forgot-password 3/hour/IP and 1/10min/account,
   register 5/hour/IP, reset/verify 10/min/IP, OAuth token 60/min/client → 429 `{error:"rate_limited"}`.
4. Login: regular users → LDAP bind only (no Django fallback); guests → users.password_hash only.
   Error codes kept: `pending_approval`, `account_deactivated`, `email_not_verified`. Generic 401 otherwise.
   First login provisioning (home dir) → agent job.
5. `/api/init` and first-user path of `/api/register` require `INIT_TOKEN` (env, printed in dari logs on
   start when no users exist) as `init_token` param.
6. Password policy for register/reset/change/admin reset: min 12 chars, max 256, not equal to username,
   not in a small embedded common-password list → 400 `{error:"weak_password"}`.
7. `/api/password`: verifies old password by real LDAP bind (ppolicy also locks). Keep 30 s lockout.
8. `/api/reset-password`: single-use DB token (1 h), invalidates all sessions of that user.
   `/api/forgot-password` always `{success:true}`; email via job. `/api/verify-email?key=` single-use (48 h).
9. `GET /api/ldap` removed → `POST /api/ldap/resync` (admin): recreates missing entries, fixes attributes,
   **never touches userPassword / pwdAccountLockedTime**.
10. `PATCH /api/user`: `linuxid` must pass the username regex and be unique; renaming uses LDAP modrdn
    (keeps password) and an agent job to rename the home dir. `is_active=false` → LDAP lock + VPN revoke
    (delete /etc/qr file, kill sessions, drop vpn row) + delete user sessions. `is_active=true` → unlock.
    `otp=false` → full VPN revoke (same as above, minus LDAP lock). `pw` for regular users → LDAP argon2.
11. `POST /api/qr` (enable VPN for self): returns `{success:true, qr:"data:image/svg+xml;base64,…"}`;
    secret stored encrypted; agent writes `/etc/qr/<linux username>` (root:root 0400, PAM format below).
    409 if already enabled.
12. `GET /api/vpn/profile`: requires an active session (no longer public).
13. Servers: list items drop `api_key`, add `has_api_key`; `POST /api/server` (create) returns
    `{success:true, api_key:"…"}` exactly once; `POST /api/server/rotate-key {pk}` → `{api_key}`.
    `ip` validated as an IP address.
14. Node API (bearer auth `Authorization: Bearer <api_key>`, no query key):
    `GET /api/node/config` (same JSON as before + `ldap_bind_dn`, `ldap_uri`, `ldap_ca_pem`),
    `POST /api/node/ldap-credential` → `{bind_dn, password}` (rotates; node stores it 0600),
    `POST /api/node/wireguard {public_key}` → `{address, listen_port, peers:[{public_key, preshared_key,
    endpoint, allowed_ips}]}`, `GET /api/storage/config` (same JSON as before, IPs are WireGuard overlay
    addresses). export_path / mount_point validated server-side: absolute, `^/[A-Za-z0-9._/-]+$`, no `..`,
    not `/`. Overlay subnet `WG_SUBNET` (default 10.250.0.0/16), address = subnet + server id.
15. `/api/transfer` returns `{success:true}`; all FS work via agent jobs (no shell).
16. `/api/logs` per_page clamped 1..100. `/api/group` members validated; stored normalized; response
    `members` still a CSV string.
17. `GET /api/logout` → `POST`. `/api/me` adds `mfa_enabled` (has vpn/totp).
18. OIDC admin: `GET/POST/PUT/DELETE /api/oauth/clients` (admin). Create returns client_secret once.
19. Health: `GET /health` → 200 "ok" (no DB detail).

## OIDC provider (dari serve)
- Issuer = PUBLIC_URL. Endpoints: `/.well-known/openid-configuration`, `/oauth/authorize`, `/oauth/token`,
  `/oauth/userinfo`, `/oauth/jwks`, `/oauth/revoke`, `/oauth/introspect`, `/oauth/logout` (RP-initiated).
- Grant types: authorization_code (+ PKCE S256 mandatory for all clients, `plain` refused) and refresh_token
  (rotation + reuse detection revokes the family). No implicit, no password grant. client auth:
  client_secret_basic / client_secret_post (confidential), none (public).
- `POST /oauth/register` (RFC 7591): only while a scope has `self_registration`; public client, consent always,
  an API scope is mandatory at `/oauth/authorize`; 20/hour/IP, at most 1000, unused ones deleted after 7 days.
- Exact redirect_uri match. state passthrough. nonce in id_token. `prompt=none|login|consent`, `max_age`.
- Login UX: `/oauth/authorize` without a valid session → 302 to SPA `/login?next=<urlencoded original
  authorize path+query>` (SPA only follows `next` values starting with `/oauth/authorize`). If client
  `require_mfa` and session has no recent `mfa_at` → SPA `/mfa?next=…` which posts a TOTP code to
  `POST /api/mfa` (user must have VPN/TOTP enrolled, otherwise `error=access_denied` to the RP).
  Consent (unless skip_consent or already granted) → SPA `/consent?…` which calls
  `GET /api/oauth/consent-info?…` and `POST /api/oauth/consent`.
- Access: user must be active, email verified, and (if client.allowed_groups set) member of one of them.
- Scopes/claims: openid (sub = stable user id string), profile (name, preferred_username = username),
  email (email, email_verified), groups (linux group names), `dari:admin` claim only for staff.
- Tokens: id_token RS256 JWT (kid from signing_keys, 3072-bit RSA, auto-created, rotation-ready, JWKS lists
  active + previous), access tokens opaque (1 h), refresh tokens opaque (30 d, rotate).

## agent (privileged) — job kinds
`home.provision {username, uid, gid}` (copy /etc/skel with no symlink following outside, chown -R without
following symlinks, chmod 750) · `home.rename {old, new}` · `home.archive_remove {username}` (tar.zst/gz via
pure Rust `tar` crate or `tar` binary with execFile-style argv, into /mnt/archive) · `home.transfer {from,
to, …}` · `vpn.write_secret {username}` (reads enc secret from DB) · `vpn.revoke {username}` (delete
/etc/qr/<u>, kill via OpenVPN management unix sockets `/run/openvpn/{udp,tcp}.sock`: `kill <cn>`) ·
`vpn.policy_sync` (write ./db/vpn_policy/servers (one IP per line) and ./db/vpn_policy/acl (`username ip`
per line: which server IPs each VPN user may reach = servers with no group restriction + servers whose
allowed groups contain the user)) · `lifecycle.daily` (deactivate expired: LDAP lock + vpn revoke + sessions;
remove users whose date_removal passed: archive home, delete LDAP entry, delete user) · `totp.import`
(one-time import of /etc/qr files) · ACL regeneration can run in serve (needs only ldapi).
Scheduler: `lifecycle.daily` enqueued at 00:00 Asia/Seoul by serve (idempotent unique per day).
PAM file format written to /etc/qr/<user> (root:root 0400):
```
<BASE32SECRET>
" RATE_LIMIT 3 30
" WINDOW_SIZE 3
" DISALLOW_REUSE
" TOTP_AUTH
```

## VPN (no python) — PQ only
- PKI with `openssl` directly (drop easy-rsa): ML-DSA-65 CA (10y) + server cert (825d, renewed when < N days).
  Existing RSA PKI is replaced at cutover → every user re-downloads the profile (announce).
- server.conf: `tls-version-min 1.3`, `tls-groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024`,
  `data-ciphers AES-256-GCM:CHACHA20-POLY1305`, tls-crypt (key in volume), `management /run/openvpn/udp.sock
  unix` (tcp.sock for the TCP instance), `status … 5`, client-connect script checks `/etc/qr/$common_name`
  exists (VPN enabled & not revoked) — rejects token-based reconnects of revoked users.
- Client profile: no `tls-groups` line (client defaults; OpenSSL 3.5 clients offer ML-KEM), requires
  OpenVPN ≥ 2.6.14 / 2.7 or OpenVPN Connect built on OpenSSL 3.5 — document.
- `auth-gen-token` default lifetime 12 h (VPN_SESSION_LIFETIME=43200), renewal 3600.
- ldap-auth: bash + `ldapwhoami -x -H ldapi://… -D cn=$u,ou=users,$base -y <(printf %s "$pw")`, username
  regex check, password from stdin (NUL-terminated).
- client-ip: bash + flock + awk map `user|hwaddr index`; validate common_name and IV_HWADDR
  (`^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$`), cap static entries per user (e.g. 5 devices). Migrate the old
  ip-map.json once (no python: jq or sed in start.sh).
- Per-user forwarding policy: a root loop in start.sh (every 5 s) reads both status files (CN → virtual IP)
  and ./db/vpn_policy/acl, builds ipset `vpn_allow` (`hash:net,net` pairs clientIP,serverIP) via
  `ipset restore` + `swap`; FORWARD: established/related accept, `-i tun+ -m set --match-set vpn_allow
  src,dst -j ACCEPT`, NAT-host 80/443 rules as before, then DROP. MASQUERADE for `dari_servers` ipset.
- Subnet math in bash (no python).

## Web (Caddy) + SPA
- Multi-stage image: node:24-alpine builds `frontend/` with adapter-static (`fallback: 'index.html'`,
  `ssr=false`), result copied into caddy:2-alpine `/srv/www`.
- Caddyfile: `/api/*`, `/oauth/*`, `/.well-known/*`, `/health` → `reverse_proxy dari:8080`; else
  `try_files {path} /index.html` + `file_server`. Security headers: HSTS (1y, includeSubDomains), CSP
  (`default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self';
  frame-ancestors 'none'; base-uri 'none'; form-action 'self'`), X-Content-Type-Options nosniff,
  Referrer-Policy no-referrer, Permissions-Policy minimal. Long-cache `/_app/immutable/*`.
- Caddy keeps trusted_proxies / front-proxy options. dari trusts X-Forwarded-For only from Caddy.

## Compute / storage node packages
- Depends: `libldap2 (>= 2.6.10)`, `libssl3t64 (>= 3.5)` | equivalent, `curl`, `jq`, `wireguard-tools`,
  nslcd, libpam-ldapd, autofs, nfs-common (storage: nfs-kernel-server). Refuse install on < Debian 13 /
  Ubuntu 26.04 (postinst check `openssl version` ≥ 3.5).
- nslcd.conf: `ssl on`, `tls_reqcert demand`, `tls_cacertfile /etc/dari/ldap-ca.crt` (CA PEM from node
  config API, pinned on first install, change only on explicit reconfigure), `binddn`/`bindpw` (per-node,
  0600 file), `nss_min_uid 70000`, `nss_min_gid 70000` (keep local accounts separate),
  `filter passwd (objectClass=posixAccount)`. PAM: pam_ldap honours ppolicy lock.
- API calls: `curl --proto =https --tlsv1.3 -H "Authorization: Bearer $KEY"` (no key in URL). Validate every
  value from the API before writing autofs maps / exports (same regexes as server; IPs via strict regex).
- WireGuard: node generates its key (`wg genkey`, 0600), POSTs public key, writes `/etc/wireguard/dari.conf`
  (PSKs 0600), `wg syncconf`. NFS mounts/exports use overlay addresses only. storage exports:
  `rw,sync,no_subtree_check,root_squash,sec=sys` to overlay IPs only; dari-home to compute overlay IPs.
  (sec=sys remains — document that root on any compute node can read homes; mitigation: no sudo for users.)
- all-smi stats: keep as is (non-sensitive), DARI fetches over the overlay if available.

## Other
- auto-update.sh: jq + Go templates, no python.
- .env.example: new vars (PUBLIC_URL, INIT_TOKEN optional, WG_SUBNET, WG_ENDPOINT, WG_PORT …), remove
  RabbitMQ/Celery vars, strong-secret instructions (`openssl rand -base64 48`).
- Docs: README.md, CLAUDE.md, compute-node/README.md updated to the new architecture.
- Tests: cargo tests for security-critical pure functions (validation, password policy, PKCE, token
  hashing, ACL builder, legacy pbkdf2 verify, TOTP file format); compose smoke test at the end.

## Additional contract details (binding for all workstreams)

### Env vars read by `dari` (serve / agent / migrate)
DB_HOST (db), DB_PORT (5432), DB_NAME, DB_USER, DB_PASSWORD · SECRET_KEY (required, ≥32 chars, no default)
· PUBLIC_URL (default `https://$SITE_DOMAIN`) · SITE_DOMAIN · LISTEN (0.0.0.0:8080)
· TRUSTED_PROXIES (comma list of hostnames/CIDRs whose X-Forwarded-For is trusted; default `caddy`, resolved
at start and every 5 min) · INIT_TOKEN (optional; if unset and there are no users, generate one and log it)
· LDAP_BASE_DN / LDAP_DOMAIN (base derived like before) · LDAP_URI (default
`ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi`) · LDAP_PUBLIC_URI (default `ldaps://$SITE_DOMAIN`)
· LDAP_CA_FILE (default /etc/openldap/certs/ca.crt, mounted read-only) · EMAIL_HOST, EMAIL_PORT,
EMAIL_HOST_USER, EMAIL_HOST_PASSWORD, EMAIL_USE_SSL, DEFAULT_FROM_EMAIL, EMAIL_SUBJECT_PREFIX (DB settings
override, as before) · WG_SUBNET (10.250.0.0/16), WG_PORT (51820) · HOME_ROOT (/dari-home), SKEL_DIR
(/etc/skel), QR_DIR (/etc/qr), ARCHIVE_DIR (/archive), VPN_POLICY_DIR (/vpn_policy), VPN_MGMT_DIR
(/run/openvpn), OVPN_PROFILE (/etc/ovpn/client.ovpn) · TZ (Asia/Seoul) · RUST_LOG.
dari serve runs as uid:gid 10001:10001. Subcommands: `dari serve`, `dari agent`, `dari migrate`,
`dari healthcheck` (HTTP GET /health on LISTEN, exit code; used by compose healthcheck — image has no shell).

### SPA ↔ OIDC / MFA endpoints
- `POST /api/mfa {code}` (portal) → `{success:true}`; sets sessions.mfa_at. 400 `{error:"mfa_not_enrolled"}`,
  401 `{error:"invalid_code"}`, rate-limited 5/min/user.
- `GET /api/oauth/consent-info?<the original authorize query string>` (oidc) →
  `{client_name, client_id, scopes:["openid","profile",…], scope_names:{"<API scope>":"name"}, user:{username,name}}` or 400 `{error}`.
- `POST /api/oauth/consent {request:"<original authorize query string>", approve:true|false}` (oidc) →
  `{redirect:"<absolute URL to send the browser to>"}`.
- `GET /api/oauth/clients` (admin) → `[{id, client_id, name, redirect_uris:[], post_logout_redirect_uris:[],
  is_public, require_mfa, skip_consent, allowed_groups:["groupname",…], created_at}]`
- `POST /api/oauth/clients {name, redirect_uris:[], post_logout_redirect_uris:[], is_public, require_mfa,
  skip_consent, allowed_groups:[names]}` → same object + `client_secret` (only for confidential clients,
  shown once). `PUT /api/oauth/clients {id, …same fields}` → `{success:true}`.
  `DELETE /api/oauth/clients?id=` → `{success:true}`. `POST /api/oauth/clients/rotate-secret {id}` →
  `{client_secret}`. Clients also have `api_scopes:["scope",…]` (absent in PUT = unchanged).
- `GET /api/oauth/scopes` (admin) → `[{id, scope, name, audience, restricted, allowed_groups:[names], created_at}]`;
  `POST {scope, name, audience, allowed_groups:[names]}` → same object; `PUT {id, name, audience, allowed_groups}`
  and `DELETE ?id=` → `{success:true}`. Also `self_registration` (absent in PUT = unchanged). Errors `invalid_scope`, `invalid_audience`, `conflict`.
- SPA routes: `/login?next=` (only follow next starting with `/oauth/authorize`; after login do a full
  `window.location.assign(next)`), `/mfa?next=`, `/consent?<authorize query>`, `/admin/oauth` (client CRUD).
- SPA sends `X-DARI-CSRF: 1` and `credentials: 'same-origin'` on every API call; JSON bodies.

### File ownership per workstream (do not edit files outside yours)
- Rust portal (A): `server/**` except `server/crates/dari-oidc/**`. Owns `server/Dockerfile`.
- Rust OIDC (B): `server/crates/dari-oidc/**` only. Must keep the public API of lib.rs / identity.rs
  (`OidcConfig`, `OidcState`, `migrator()`, `router()`, `IdentityProvider`, `SessionInfo`, `UserClaims`)
  source-compatible (adding fields is allowed only by coordinating via the final report).
- Frontend (F): `frontend/**` (SPA). Not the web image Dockerfile.
- Infra (I): `ldap/**`, `vpn/**`, `caddy/**`, `web/**` (new: web image = SPA build + Caddy), `compose.yml`,
  `compose-dev.yml`, `compute-node/**`, `storage-node/**`, `auto-update.sh`, `install-auto-update.sh`,
  `.env.example`, `README.md`, `CLAUDE.md`.
- Deleting `backend/` and final integration: lead (not the workstreams).

# Phase 3 — sites, NFS, lab admins (consolidated 2026-12-13, AUTHORITATIVE)

History (all superseded, do not implement): Kerberos/KDC/gssproxy/krb5p, removal of WireGuard, PATs +
`/api/lab/ops` + `dari-lab` CLI + portal op form, `labsudo`/`labctl`/`labfs` names, `labsudo apt`, per-lab
`/scratch/<lab>` dirs, staff bypass for lab file ops.

User decisions (2026-12-13):
1. No Kerberos. NFS is `sec=sys` + `root_squash` everywhere.
2. Servers are grouped into **sites** (buildings), each with a private NFS subnet (VIP network, e.g. 192.168.x).
   Same site → NFS over the private network, no encryption. Different sites → WireGuard + PSK tunnels only
   between cross-site pairs, NFS over the overlay.
3. Lab = linux group, lab admins = its group admins (existing `group_admins`). **Only lab admins** (no staff
   bypass) can use `nfssudo`: a fixed set of file operations, executed as root on the storage node, only on
   entries whose group is a lab they administer.
4. A compute server may have an **owner lab**; that lab's admins get real `sudo` (full root) there.
5. Shared servers (no owner lab): system areas are staff-only; packages via portal **package requests**
   (lab admin requests, staff approves, node applies with restricted apt rules).
6. Local scratch on every compute node: one dir, exactly like /tmp (root:root 1777), optional age-based purge.

## 1. Database (new migration `1100_phase3.sql` in crates/dari)
- `sites(id bigserial PK, name text UNIQUE NOT NULL, nfs_subnet cidr NOT NULL)`.
- `servers`: `+ site_id bigint NULL REFERENCES sites(id) ON DELETE SET NULL`, `+ nfs_ip inet NULL` (must lie in the
  site's subnet; unique per site), `+ lab_group_id bigint NULL REFERENCES linux_groups(id) ON DELETE SET NULL`
  (compute only; the group must be one of the server's allowed groups — enforced in the API, and an allowed-groups
  edit that drops it clears lab_group_id), `+ scratch_dir text NOT NULL DEFAULT '/scratch'` (validated abs path, not
  `/`, not under /home, /etc, /usr, /var/lib/dari, /proc, /sys, /dev, /run, /boot), `+ scratch_purge_days integer
  NOT NULL DEFAULT 0 CHECK (scratch_purge_days BETWEEN 0 AND 3650)`.
- `linux_groups`: `+ labadm_gid integer UNIQUE NULL CHECK (labadm_gid BETWEEN 90000 AND 99999)`.
- `node_ops(id bigserial PK, server_id bigint NOT NULL REFERENCES servers ON DELETE CASCADE, kind text NOT NULL,
  payload jsonb NOT NULL, status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','failed')),
  result jsonb, requested_by bigint NULL REFERENCES users ON DELETE SET NULL, origin_server_id bigint NULL,
  created_at, started_at, finished_at)`, index (server_id, status, id). `NOTIFY dari_node_ops, '<server_id>'` on insert.
  Ops left `running` for > 15 min are re-queued once, then failed.
- `nfssudo_sessions(token_hash bytea PK, server_id, user_id, expires_at)` — 5-minute grants (see §5).
- `package_requests(id bigserial PK, server_id bigint NOT NULL REFERENCES servers ON DELETE CASCADE, user_id bigint
  NULL REFERENCES users ON DELETE SET NULL, action text CHECK (action IN ('install','remove')), packages text[] NOT NULL,
  reason text NOT NULL DEFAULT '', status text CHECK (status IN ('pending','approved','rejected','done','failed'))
  DEFAULT 'pending', decided_by bigint NULL REFERENCES users ON DELETE SET NULL, decided_at timestamptz, result text,
  created_at timestamptz DEFAULT now(), node_op_id bigint NULL)`.
- Regular group names may not start with `labadm-` (validation + create/rename refusal).

## 2. Addressing and WireGuard
- `same_site(a, b)` = both have `site_id` set, equal, and both have `nfs_ip`. A server without a site (or without
  nfs_ip) is in a site of its own.
- Address a client uses for a storage server: same site → storage `nfs_ip`; otherwise → storage `wg_address`.
  Address a storage server sees for a client: same site → client `nfs_ip`; otherwise → client `wg_address`.
- `POST /api/node/wireguard` returns peers only for cross-site pairs (compute↔storage, storage↔storage);
  `{address, listen_port, peers: []}` when none (node then removes the wg interface). wg_psks for pairs that became
  same-site are deleted.

## 3. Node config API changes
`GET /api/node/config` (compute; storage nodes also call it for LDAP/nslcd) — existing fields stay; changes:
- `nfs_shares: [{name, address, export_path, mount_point, same_site}]` (`address` per §2; `server_ip` kept as an
  alias of `address` for one release).
- `home_server_address` (alias `home_server_ip` kept) per §2.
- `owner_lab: null | {group: "<lab>", sudo_group: "labadm-<lab>"}` — only for compute servers with lab_group_id
  and whose lab has a labadm group.
- `scratch: {dir, purge_days}` (compute).
- `site: null | {name, nfs_ip}`.
`GET /api/storage/config`:
- `exports: [{path, clients: [{address, same_site}]}]` (`allowed_ips` kept as alias = addresses).
- Visibility of a share to a compute node = exactly the node_config rule (share groups ∩ server allowed groups,
  share_servers). Fix: today storage exports go to ALL compute overlay IPs — must use the same rule.
- Homes: `dari_home: bool`, `home_root` (export path, default `/dari-home`), `homes: [{username, uid, gid,
  clients:[{address, same_site}]}]` — one export per user home, to exactly the compute nodes the user may log in
  to (unrestricted node → all users). `dari_home_ips` dropped (kept empty for one release).
- Export options written by the storage node: `rw,sync,no_subtree_check,root_squash,sec=sys,secure`; nothing from
  the API is ever interpolated without validation (paths regex, IPs parsed).

## 4. labadm groups (LDAP)
- For each linux group with ≥ 1 group admin: allocate `labadm_gid` (lowest free in 90000–99999), LDAP posixGroup
  `cn=labadm-<lab>,ou=groups,<base>` with `gidNumber`, `memberUid` = Linux usernames of its admins (admins without a
  Linux account / guests skipped). Removed when the last admin is removed (gid released). Synced in the same
  transaction flow as group admin changes (`POST/DELETE /api/groupadmin`), on group rename/delete, user rename/
  removal, and in `ldapsync` resync / serve start.
- Node LDAP ACL: a node that can see group `<lab>` can also see `labadm-<lab>`. nslcd `filter group` already
  allows gid ≥ 70000.

## 5. nfssudo (DARI side)
Path model: the CLI sends absolute paths as seen on the compute node. DARI maps them using that node's own view:
`/home/<user>/rest` → (home server, `<home_root>/<user>/rest`) if the user is allowed on that node; `<mount_point>/rest`
of a share visible to that node → (share's storage server, `<export_path>/rest`). Anything else →
`not_nfs_path`. Path validation: `^/[A-Za-z0-9._/@+ -]+$` (space allowed), no `..` component, no `//`, ≤ 4096 bytes.
Endpoints (node bearer key, compute servers only):
- `POST /api/node/nfssudo/auth {uid, password}` → DARI resolves uid → active non-guest user with a Linux account
  (users.linux uid); checks the user is a group admin of ≥ 1 lab (`not_lab_admin` otherwise, no password check);
  verifies the password with an LDAP simple bind as the user (ppolicy applies; login rate limiter keyed by
  username and by server). OK → `{token, expires_in: 300, labs: ["lab-a", …]}`; token stored hashed in
  nfssudo_sessions bound to (server_id, user_id). Wrong password → 401 `invalid_credentials`.
- `POST /api/node/nfssudo/op {token, uid, op, recursive, args, paths:[…]}` →
  re-checks (every call) the token, the uid, active, lab-admin status; computes the **allowed lab gids** = gids of
  labs the user administers; if the origin server has an owner lab, ∩ {owner lab gid} (ceiling: a lab-owned node,
  whose root is that lab's admin, can never act for another lab). Rate limit 30 ops/min/user. Splits paths per
  storage server, enqueues one `node_ops` row per storage server with kind `nfs.<op>` and payload
  `{op, recursive, rel_root (export root), rel_paths, allowed_gids, args, caller_uid}`; for `chown` the payload
  carries `chown_targets: {"<lab gid>": [allowed uids]}` (members, primary or secondary, of that lab) and the
  resolved uid/gid; for `chgrp` the target gid must be in allowed_gids; `takeover` = chown to the caller (caller must
  be a member of the entry's lab, which admins are not necessarily → allowed for admins regardless). Returns
  `{ops: [ids]}`. Audit: `logs` service "LabAdmin", one line per request (`nfssudo <op> [-R] … on <server>:<paths>`).
- `GET /api/node/nfssudo/op?ids=1,2` → `[{id, status, result}]` (only ops created from this node).
- `GET /api/node/nfssudo/log?token=…` → last 50 LabAdmin log lines of the caller's labs.
- ops: `chown [-R] user[:group]`, `chgrp [-R] group`, `chmod [-R] mode` (octal ≤ 0o2777 with setgid only applied to
  dirs, or symbolic `[ugoa]*[+-=][rwxXs]*` comma list; `u+s`, `t`, any setuid refused → `invalid_mode`),
  `rm [-r] path…` (never the export root / a home root itself), `takeover [-R] path…`, `fixperm path…` (recursive:
  dirs with lab gid get g+s; for entries with lab gid add ACL `group:labadm-<lab>:rwx` (`rw-`/`rwX` semantics:
  rwx on dirs, rw on files keeping x if any x bit) and on dirs default ACL `group:<lab>:rwx`,
  `group:labadm-<lab>:rwx`, `mask::rwx`).
- Guests and non-admins never get a token. No staff bypass.

## 6. Node ops queue (all node types)
- `GET /api/node/ops/next?wait=25` (bearer, any server type) → `204` on timeout or `{id, kind, payload}`; marks running.
  `POST /api/node/ops/result {id, ok, result}` (result: `{changed, skipped, errors:[{path, error}] (≤ 50), output?}`).
  Kinds: `nfs.chown|chgrp|chmod|rm|takeover|fixperm` (storage), `home.provision|rename|archive_remove|transfer`
  (storage, the dari-home server — when a dari-home server is configured the serve side enqueues these here
  instead of agent jobs; the DARI agent keeps doing them on its local HOME_ROOT only when none is set; archive goes to
  the storage node's `<home_root>/.archive/` instead of /archive in that case), `apt.install|remove` (compute).
- The old `/api/storage/config` endpoints stay.

## 7. Owner lab → sudo (compute)
- Admin can set `lab_group_id` only on compute servers that are restricted to groups including that lab. UI warns
  "the lab's admins become root on this server".
- node-sync writes `/etc/sudoers.d/dari-lab` (0440 root, checked with `visudo -cf` before moving in place; removed
  when owner_lab is null): `%labadm-<lab> ALL=(ALL:ALL) ALL` and `Defaults:%labadm-<lab> timestamp_timeout=5,
  use_pty, log_output`. sudo authenticates via PAM → nslcd (LDAP password).
- Best-effort audit: `dari-node sudo-forward` (systemd timer, 1 min) reads `journalctl -o json _COMM=sudo` since its
  cursor and posts `POST /api/node/audit {entries:[{username, command, at}]}` (≤ 200 per call, command ≤ 1024 chars);
  DARI stores LabAdmin log lines for known users of that server's owner lab only.

## 8. Package requests (shared compute servers)
- Lab admins: `POST /api/package-requests {server, action, packages:[…], reason}` — server must be compute, have no
  owner lab, and the caller must be admin of a group in the server's allowed groups (any lab admin if unrestricted).
  Package names `^[a-z0-9][a-z0-9+.-]{0,62}$`, 1–20 names. `GET /api/package-requests` → own labs' requests (staff:
  all, `?status=`). `DELETE /api/package-requests?pk=` (requester, while pending).
- Staff: `POST /api/package-requests/decide {pk, approve: bool, note}` → approve enqueues node op `apt.<action>`.
  Result updates status done/failed with output (≤ 16 KiB).
- Node executes (`dari-node ops`, root): never a shell; env cleared (`DEBIAN_FRONTEND=noninteractive`,
  `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C.UTF-8`); `-o DPkg::Lock::Timeout=300`; first `apt-get -s` (simulate):
  refuse if it would remove anything for install, remove anything not in `/var/lib/dari/requested-packages` for
  remove, touch a protected package (dari-*, nslcd, libnss-ldapd, libpam-ldapd, nfs-common, nfs-kernel-server, autofs,
  wireguard*, openssh-*, sudo, systemd*, linux-image-*, linux-headers-*, apt, dpkg, libc6, any Essential/Priority
  required), or install a package whose candidate is not from a signed configured repo (`apt-cache policy` origin; no
  `trusted=yes`). Then real run with `-y`. Installed names appended to `/var/lib/dari/requested-packages`.
  Audit "LabAdmin" lines for request, decision, result.

## 9. dari-node (new crate `server/crates/dari-node`, static musl binary, multicall)
- argv0 `nfssudo` → CLI. Subcommands `dari-node labd` (compute, root, socket-activated `dari-nfssudo.socket` at
  `/run/dari/nfssudo.sock` 0666), `dari-node ops` (all nodes, root service), `dari-node sudo-forward` (compute).
- Config: reads `/etc/dari/compute-node.conf` or `/etc/dari/storage-node.conf` (existing files: DARI URL + key path).
  HTTPS client: rustls with aws-lc-rs, key exchange groups restricted to X25519MLKEM768 / SecP256r1MLKEM768 /
  SecP384r1MLKEM1024 (only those rustls supports; at least X25519MLKEM768), TLS 1.3 only, system roots (the public web
  cert is classical ECDSA — fine, only KEX must be PQ). Never fall back.
- CLI↔labd protocol: length-prefixed JSON over the unix socket. labd identifies the caller with SO_PEERCRED (uid, pid)
  and the caller's session id (`/proc/<pid>/stat` field 6); grant cache key (uid, sid) → DARI token, 5 min. If no
  grant, labd asks the CLI for the password (CLI reads from /dev/tty with echo off, `[nfssudo] password for <user>:`),
  3 attempts. labd canonicalises nothing on the node side except: paths made absolute against the caller's cwd
  (read from `/proc/<pid>/cwd` link target) and lexically normalised (no symlink resolution, `..` rejected).
  Unsupported first word → prints usage with the supported ops, exit 2.
- Output: per op `changed N, skipped M (not your lab's group), errors K` + first errors; exit 0 if no errors.
- Storage executor (`nfs.*`): open the export root with `O_PATH|O_DIRECTORY|O_NOFOLLOW`, then every target via
  `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV)`; recursion with fds
  (`openat(O_DIRECTORY|O_NOFOLLOW)` + `getdents64`), never crossing `st_dev`; symlinks are never followed nor changed
  (counted as skipped); act only if `st_gid ∈ allowed_gids` (checked via fstat on the opened fd, change via
  `fchownat(fd, "", AT_EMPTY_PATH)` / `fchmod` on an O_PATH-reopened fd, or `*at` with AT_SYMLINK_NOFOLLOW on the
  parent dir fd); `rm -r` = post-order unlinkat, a dir removed only if it is empty afterwards and its own gid matches.
  chmod strips setuid/sticky always; setgid kept only on dirs. ACLs via `setxattr system.posix_acl_access/default` on
  the fd (build the xattr binary format directly; no setfacl shell-out).
- Home executor: as the DARI agent's home.rs, re-implemented with the same fd-based safety.
- Tests: unit tests for path mapping/normalisation, mode parsing, ACL xattr encoding, apt plan parsing; an integration
  test of the executor in a tempdir (gid filtering, symlink refusal, mount boundary via a different dev is optional).

## 10. Node packages
- Both .debs ship `/usr/lib/dari/dari-node` (built by build.sh in a docker rust:alpine musl stage, same toolchain as
  server/Dockerfile) and systemd units: `dari-node-ops.service` (both), compute: `dari-nfssudo.socket` +
  `dari-nfssudo@.service` or Accept=no service, `dari-sudo-forward.{service,timer}`, `dari-scratch-purge.{service,timer}`
  (daily; `find <dir> -xdev -mindepth 1 \( -atime +N -a -mtime +N \) -delete` via execve, skip when N = 0);
  `/usr/bin/nfssudo` → symlink to `/usr/lib/dari/dari-node`.
- compute node-sync: scratch dir (root:root 1777, created if missing, never chmod'ed if it is a mount point owned
  differently? → always enforce 1777 root:root), sudoers per §7, autofs uses `address` fields, `acl` package
  dependency, WireGuard only when peers non-empty.
- storage node-sync: nslcd + libnss-ldapd (node bind DN via `/api/node/ldap-credential`, same as compute; storage
  nodes see all users/groups ≥ 70000), `RPCMOUNTDOPTS="--manage-gids"` (Debian `/etc/default/nfs-kernel-server` or
  `/etc/nfs.conf` `[mountd] manage-gids=y`), exports per §3 (homes per user), WireGuard only for cross-site peers,
  `acl` dependency.
- shellcheck clean; scripts keep `set -o pipefail` rule (no pipe into grep -q).

## 11. SPA
- Admin: "Sites" page (list/create/edit/delete name + subnet); server edit dialog: site select, NFS IP, owner lab
  select (only for compute; options = the server's allowed groups) with the root warning, scratch dir + purge days;
  "Package requests" admin page (pending first; approve/reject with note; result output).
- Non-admin, shown to group admins: "Lab" page: list of labs they admin, nfssudo usage help (examples), recent
  LabAdmin activity (`GET /api/lab/activity?group=` → last 100 log lines for that lab), package request form for
  shared servers they may request on (`GET /api/package-requests/servers`) + their requests.
- ko/en locales for everything; error codes added to `lib/errors.js` KNOWN list.

## 12. Docs
README (Sites/NFS model, nfssudo, owner-lab sudo, package requests, scratch), CLAUDE.md (layout, job/op kinds,
endpoints), storage-node/README.md, compute-node README if present. Risk statement: sec=sys trusts clients — root on a
compute node can act as any uid whose files that node mounts; therefore exports are scoped per node and lab-owned
nodes' root (lab admins) only ever sees its own lab's data plus homes of users allowed there.

## 13. Portal API shapes (shared by server + SPA; session-authenticated, CSRF as usual)
Existing conventions: admin save = `POST /api/<thing> {pk?, …}` → `{success:true, pk}`, delete = `DELETE /api/<thing>?pk=`.
- `GET /api/sites` (admin) → `[{pk, name, nfs_subnet, server_count}]`; `POST /api/site {pk?, name, nfs_subnet}`;
  `DELETE /api/site?pk=` (servers fall back to no site). Errors: `invalid_name`, `invalid_subnet`, `name_taken`.
- `GET /api/servers` items gain `site_pk, site_name, nfs_ip, lab_group_pk, lab_group, scratch_dir, scratch_purge_days`;
  `POST /api/server` accepts `site_pk (null clears), nfs_ip ("" clears), lab_group_pk (null clears), scratch_dir,
  scratch_purge_days`. Errors: `nfs_ip_not_in_site`, `nfs_ip_taken`, `lab_not_allowed_group` (owner lab must be an
  allowed group), `lab_only_compute`, `invalid_scratch_dir`, `invalid_purge_days`.
- `GET /api/lab/mine` (any user) → `[{group_pk, group, labadm_group}]` (labs the user administers; `[]` otherwise).
- `GET /api/lab/activity?group_pk=` (admin of that lab, or staff) → `[{created_at, username, content}]` (last 100
  "LabAdmin" lines about that lab).
- `GET /api/package-requests/servers` (lab admins) → `[{pk, domainname}]` shared compute servers they may request on.
- `GET /api/package-requests[?status=]` → `[{pk, server_pk, server, action, packages, reason, status, requester,
  created_at, decided_by, decided_at, note, result}]` (lab admins: requests on servers they may request on; staff: all).
- `POST /api/package-requests {server_pk, action, packages, reason}` → `{success, pk}`; `DELETE /api/package-requests?pk=`.
  `POST /api/package-requests/decide {pk, approve, note}` (staff). Errors: `invalid_package_name`, `too_many_packages`,
  `server_has_owner_lab`, `not_lab_admin`, `not_pending`.
- `package_requests` gets a `note text NOT NULL DEFAULT ''` column (staff decision note).
- `/api/me` gains `lab_admin: bool`.
- (2026-12-13) Cross-site NFS mounts add `nconnect=4`; WireGuard MTU 1420 by default, optional node config `wg_mtu`
  (1280–8920, for jumbo-frame links between buildings). Server: optional setting `wg_mtu` exposed in node_config.

# Phase 4 — site satellites (decided 2026-12-13, AUTHORITATIVE; replaces node-level WireGuard)

User decision: the goal is **fault tolerance when the link between buildings breaks**. One identity authority
(the central DARI: users, groups, labs, SSO, VPN, portal), plus **one satellite appliance per building**
(also in the central DARI's own building; the DARI host itself stays out of the data path).

## Roles
- **Control plane** (always over the public network with PQ TLS, no WireGuard needed): nodes ↔ central DARI API
  (node config, nfssudo, ops), satellite ↔ central DARI API (site config) and satellite LDAP replica ← central
  LDAPS (syncrepl).
- **Data plane** (NFS between buildings): node → its building's satellite → site-to-site WireGuard (PSK) → remote
  satellite → storage. Routed, **no NAT** (storage sees the client's real nfs_ip, so per-client export scoping
  stays intact). Inside a building: plain NFS over the VIP network, as before.
- Nodes run **no WireGuard**. `servers.wg_public_key/wg_address`, `wg_psks` between servers, `/api/node/wireguard`
  and the node WG scripts are removed (migration drops the columns/table; endpoint returns 410 `gone` for one release).
- Every NFS participant (compute or storage server that mounts/exports) must belong to a site and have an nfs_ip;
  addresses are always nfs_ip. A standalone server elsewhere = its own site with its own satellite (can be the
  same machine: the satellite stack runs on it).
- Site subnets must not overlap (enforced).

## Satellite = `site/` compose stack (reuses the images)
- `ldap` service: the existing ldap image in **consumer mode** (`LDAP_ROLE=consumer`): read-only syncrepl replica
  (refreshAndPersist, retry forever) of the central LDAP over LDAPS (PQ groups, central CA pinned from site config),
  bound as `cn=site-<id>,ou=sites,<base>` (password from site config). Replicates `ou=users`, `ou=groups`,
  `ou=nodes`, `ou=policies` (NOT `ou=guests`). Own ML-DSA-65 CA + cert for its LDAPS :636 on the VIP network (same
  start.sh logic); its CA PEM is reported to central. ppolicy on the consumer: failures/lockouts tracked locally
  (`olcPPolicyForwardUpdates` off), central locks (deactivation) replicate. Per-node ACLs: the satellite applies the
  ACL list from site config (same builder as central, restricted to that site's nodes) via its local ldapi.
- `dari site` service (same dari image, new subcommand; host network, caps NET_ADMIN only, root): polls
  `GET /api/site/config` every 60 s (bearer site key), writes the replica config/ACLs (ldapi socket shared with the
  ldap container), manages the WireGuard interface `dari-site` (keys generated locally, public key registered with
  `POST /api/site/register {wg_public_key, ldap_ca_pem, endpoint}`), routes the other sites' subnets via the tunnel,
  nftables: forward only between site subnets over `dari-site`, TCP 2049 (NFS) + ICMP (PMTU) + established, MSS
  clamping to the tunnel MTU (`wg_mtu`, default 1420), drop everything else; no NAT. Keeps the last good config on
  disk and keeps running when central is unreachable.
- Central side: `sites` gain `api_key_hash, wg_public_key, wg_address (overlay /32 from WG_SUBNET), endpoint
  (host:port, public), ldap_ca_pem, last_seen`. Admin page: create site → shows site API key once (+ rotate);
  status (last_seen, replica CA fingerprint, tunnel peers). Site-pair PSKs in `site_psks` (encrypted).
  `GET /api/site/config` → `{site:{id,name,nfs_subnet}, ldap:{provider_uri, base_dn, bind_dn, password (rotated on
  rotate-key), central_ca_pem}, acls:[…], wg:{address, listen_port, mtu, peers:[{public_key, preshared_key,
  endpoint, allowed_ips:[overlay/32, peer nfs_subnet]}]}, nodes:[{nfs_ip}]}`.
  LDAP: `ou=sites` with `cn=site-<id>` (simpleSecurityObject, `{ARGON2}`), ACL: read of the replicated subtrees incl.
  userPassword for site DNs (high value: document; satellite LDAP data dir root-only).
## Nodes
- node config: `ldap_uris: [site replica (ldaps://<satellite nfs_ip>), central]` and `ldap_ca_pem` = bundle (site CA +
  central CA); nslcd uses both URIs in order (failover). `routes: [{subnet, via}]` = other sites' subnets via the own
  satellite's nfs_ip; node-sync applies them with `ip route replace` (and removes stale dari routes; tagged with
  `proto 222`/a dedicated table-less marker). `wg_*` removed. Node-sync must keep the last good config when central
  is unreachable (never tear down mounts/LDAP config on fetch failure).
- Behaviour during a building partition: logins (LDAP replica), sudo, same-building NFS keep working; cross-building
  NFS, nfssudo, package requests, password changes, new users and deactivations wait until the link returns
  (a user deactivated during the outage can still log in in the cut-off building until replication resumes:
  documented).
## VPN
Unchanged (central). VPN clients reach other buildings' servers via central's building satellite route (central VPN
container gets routes to all site subnets via its building's satellite).
- Satellite forwarding rules (amends the nft line above): site subnet ↔ site subnet TCP 2049 + ICMP; the central VPN
  subnet (`VPN_SUBNET`, NATed by the vpn container to the central host's VIP? → NO: the vpn container MASQUERADEs to its
  host's nfs_ip, so remote satellites see the central DARI host's nfs_ip) → any port on site subnets (per-user policy
  is already enforced by the vpn container's ipset); optional global setting `site_forward_ports` (e.g. "22,8888") for
  extra site↔site TCP ports. The DARI host must therefore have an nfs_ip in its building's site (setting
  `central_nfs_ip`).

## Phase 4 — API shapes (shared by server + SPA + nodes)
- `GET /api/sites` items gain `endpoint, wg_address, last_seen, has_key, ldap_ca_fingerprint (sha256 hex or null),
  replica_uri`. `POST /api/site` on create returns `{success, pk, api_key}` (shown once). `POST /api/site/rotate-key
  {pk}` → `{api_key}` (also rotates the site's LDAP replication password on next config fetch). `POST /api/site`
  accepts `endpoint` ("host:port", public address of the satellite's WireGuard; validated host + port).
- Settings via `POST /api/defaults` / `GET /api/defaults`: `central_nfs_ip` (must lie in some site's subnet, "" clears),
  `site_forward_ports` ("" or comma list of TCP ports 1–65535 except 2049, ≤ 20), `wg_mtu` (existing).
- Satellite API (bearer site key): `GET /api/site/config` (shape in Phase 4 "Central side"), `POST /api/site/register
  {wg_public_key, ldap_ca_pem, endpoint?}`, `POST /api/site/heartbeat {replica_csn?, tunnel:[{public_key,
  latest_handshake}]}` (updates last_seen; optional, config fetch also updates last_seen).
- Node config: `ldap_uris: [..]` (replica first when the node's site has a registered satellite CA, then central
  `ldap_uri`), `ldap_ca_pem` = central CA + site CA (PEM bundle), `routes: [{subnet, via}]`, `site_forward_ports` not
  needed on nodes. `ldap_uri` kept = central for one release. `nfs_shares[].address` / `home_server_address` = nfs_ip
  always; `same_site` kept (false → mount with nconnect=4). `wg_*` removed; `/api/node/wireguard` → 410 `gone`.

# Phase 5 — separate admin panel on a local address/port (decided 2026-12-13, AUTHORITATIVE)

User decision: the admin panel must not be reachable on the public 443 at all, only on a local IP + its own port.

## dari: two listeners, two routers
- `LISTEN` (default `0.0.0.0:8080`, public site via Caddy): everything that is not staff-only — auth/portal for
  users, lab admin APIs (`/api/lab/*`, package request create/list/cancel), group-admin APIs that non-staff group
  admins use, OIDC (`/oauth/*`, `/.well-known/*`, `/api/oauth/consent*`), node/storage/site APIs, `/health`.
  **No staff-only route is mounted on this router** (requests get 404, not 403).
- `ADMIN_LISTEN` (default `0.0.0.0:8081`, reached only through the Caddy admin site): every handler that uses the
  `Admin` extractor today, `/api/oauth/clients*`, `/api/init` (first-run setup moves here), staff decision endpoints,
  plus the minimum auth endpoints for the admin origin (`/api/admin/login`, `/api/admin/logout`, `/api/admin/me`,
  `/api/admin/mfa-enroll`). Same paths as today for the admin handlers (so the SPA admin pages keep working).
- Defense in depth on the admin listener: the client IP (from Caddy's X-Forwarded-For, trusted proxies only) must be
  in `ADMIN_ALLOWED_NETS` (default `127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7`), else 404.
- Separate admin session: cookie `__Host-dari_admin` (Secure, HttpOnly, SameSite=Strict, Path=/), DB table
  `admin_sessions` (hashed token, user_id, created_at, last_seen, ip), absolute lifetime 8 h, idle timeout 30 min.
  Only active staff can create one. **TOTP is mandatory for admin login**: password (LDAP bind as for portal login) +
  TOTP code in the same login request; a staff user without an enrolled TOTP gets `mfa_enrollment_required` with an
  enrollment token → `/api/admin/mfa-enroll` shows the secret/QR and accepts the first code (stores the secret as the
  portal does). Public `dari_session` cookies are never accepted on the admin listener and vice versa.
- CSRF on the admin listener: `X-DARI-CSRF: 1` and, if present, `Origin` must equal `ADMIN_PUBLIC_URL`
  (default `https://<ADMIN_BIND host>:<port>`).
- Audit: admin logins/failures as log lines (service "Admin").
- `/api/init` on the admin listener only; INIT_TOKEN still required.

## Caddy: second site
- Env `ADMIN_BIND` (e.g. `192.168.1.10:9443`; default `127.0.0.1:9443`) → compose publishes exactly that
  (`"${ADMIN_BIND:-127.0.0.1:9443}:9443"`), never 0.0.0.0 by default. Caddy site `:9443` with `tls internal`
  (Caddy's local CA; ECDSA leaf; TLS 1.3, Caddy's default X25519MLKEM768 KEX) unless `ADMIN_TLS` is set to
  `cert <file> <key>`-style import for a real internal-hostname cert. `remote_ip` matcher with `ADMIN_ALLOWED_NETS`
  (others → 404). Serves the SPA (same build) with `/` → redirect `/admin`, proxies `/api/*` to `dari:8081`, nothing
  else (no /oauth, no /api/node).
- Public site: `/admin*` (SPA routes) → 404; `/api/*` still to dari:8080 (which has no admin routes).
- The admin CA root (`/data/caddy/pki/authorities/local/root.crt`) is documented: copy it out once and trust it on
  admin PCs (`docker compose exec caddy cat …`).
- compose-dev: admin site at `http://localhost:8443`? → keep TLS internal also in dev at `https://localhost:9443`.

## VPN access for admins
- Optional setting `admin_vpn_access` (default true): staff VPN clients get an allow pair to the DARI host's admin
  address (central_nfs_ip or the IP part of ADMIN_BIND) in the vpn policy (ipset), so remote admins reach the admin
  port over VPN; other VPN users don't. Requires ADMIN_BIND on a LAN/VIP address.

## SPA
- Admin pages use the admin auth endpoints: login page for the admin origin (username, password, TOTP; enrollment
  flow with QR), session expiry handling (401 → admin login), logout. `/admin` routes only make sense on the admin
  origin; on the public origin the admin menu link is removed (staff see a note "Admin panel: use the local admin
  address" without the address).
- Detect the admin origin by `GET /api/admin/me` (404 on the public listener).

## Docs
README/CLAUDE.md: admin access model, ADMIN_BIND/ADMIN_ALLOWED_NETS/ADMIN_PUBLIC_URL/ADMIN_LISTEN, trusting the
local CA, VPN access, first-run (`/api/init`) now via the admin address.

## Phase 5 amendment — security review (보안성 검토) requirements (2026-12-13, AUTHORITATIVE, overrides Phase 5 above)
Mapping of the institution's review items:
1. **No remote admin access**: `admin_vpn_access` is dropped entirely (no VPN path to the admin port, no setting).
   The admin port is reachable only from designated admin terminals on the internal network.
2. **Designated admin terminals (IP + MAC)**: `ADMIN_TERMINALS` = comma list of `ip` or `ip@mac`
   (e.g. `192.168.1.20@aa:bb:cc:dd:ee:01`). Replaces `ADMIN_ALLOWED_NETS` (no ranges by default; empty = only
   127.0.0.1/::1 from the host itself). Enforcement in two layers:
   - dari admin listener: client IP must be one of the terminal IPs (404 otherwise).
   - Host firewall (MAC can only be checked on the host, same L2 segment): the existing host helper (`dari site-routes`,
     host network, NET_ADMIN; generalise it to `dari host-guard` or add a sibling mode) installs an nftables table
     `inet dari_admin` hooked at **prerouting priority -300** (before Docker's DNAT) that, for packets to the admin
     port (ADMIN_BIND), accepts only `ip saddr <ip> ether saddr <mac>` pairs (IP-only entries match IP only) and drops
     the rest; also log drops (rate-limited). Documented: MAC checks only work when terminals are on the same
     L2 segment as the DARI host.
3. **Dedicated admin accounts, separate from user accounts**: admin-panel logins use **admin accounts** that are not
   portal users: table `admin_accounts(id, username unique (^[a-z][a-z0-9_-]{2,31}$), name, password_hash argon2id,
   totp_secret_enc, created_at, created_by, last_login_at, disabled bool)`; no LDAP entry, no Linux account, no
   VPN, no SSO, cannot log in to the portal. First admin account is created by `/api/init` on the admin listener
   (INIT_TOKEN); further ones by admins (list/create/disable/reset password+TOTP, cannot disable yourself / the last
   one). Password policy as for users + min length 12. TOTP mandatory (enrolled at first login). The `users.is_staff`
   flag no longer grants anything in the admin panel (keep the column for now; staff-only portal behaviour removed;
   staff decisions are made in the admin panel). `/api/init` creates only the admin account (no user).
   Lockout: 5 failed logins → 15 min lock per account; per-IP rate limit.
4. **Default accounts removed/changed**: LDAP `olcRootPW` for the data DB and cn=config are deleted after the first
   bootstrap (ldapi peercred `manage` is the only admin path; `LDAP_ADMIN_PASSWORD` only needed for the first start —
   document "remove it from .env afterwards"); Caddy admin API disabled (`admin off`); no default/demo users anywhere.
5. **Unneeded ports removed / port review**: published ports are exactly 80/443 (public), ADMIN_BIND (internal),
   VPN_PORT udp/tcp, 636 (LDAPS for satellites/nodes — document restricting it with the host firewall to satellite
   and node IPs: `LDAPS_ALLOWED` list enforced by the same host-guard nftables table, default empty = open as today).
   Add `scripts/port-check.sh`-style doc section listing expected listening ports (`ss -tulpn` comparison) — keep it
   bash, shellcheck-clean.
6. **Access logs ≥ 6 months, periodic review**: DB `logs` never purged before 190 days (explicit: purge job keeps ≥
   190 days, setting `log_retention_days` min 190, default 400); Caddy access logs rolled daily with
   `roll_keep_for 4560h` (190 days) for both sites (admin site has its own file); VPN connect/disconnect/auth-failure
   events recorded in DB logs (service "VPN") via the agent reading the OpenVPN status/log or client-connect hooks
   writing to a spool file the agent ingests; admin-account logins/failures and every admin mutation logged
   (service "Admin", with admin username + client IP). Admin panel: "접속기록" page with filters (date range,
   service, user/admin, failures only) and CSV export, for the periodic review.
7. **TLS for credentials**: already (public 443, admin TLS internal, LDAPS PQ, node API PQ). Admin site HTTP→HTTPS
   only; no plain HTTP admin listener exposed.
8. **Encryption keys for personal data**: TOTP secrets/PSKs already sealed with keys derived from SECRET_KEY; document
   key handling; no change to name/email storage in this phase (note as open item).
9. **Patching**: auto-update.sh already; document.
- (user, 2026-12-13) Public 80/443 are the explicit exception: the user-facing portal/SSO/node API stay reachable
  from anywhere on 80/443 (user service); everything administrative stays internal-only.
- (user, 2026-12-13) **Several local admin addresses** (e.g. one per internal network). Design change:
  - `ADMIN_BIND` = list (comma/space) of `ip:port` (port defaults to 9443); default `127.0.0.1:9443`.
  - New compose service `caddy-admin` (same web image, its own Caddyfile `caddy/Caddyfile.admin`, its own data volume
    for the local CA), `network_mode: host`, `bind` to exactly the listed addresses (no Docker port publishing, so the
    host firewall's normal `input` hook applies; the host guard filters the admin ports with ip+mac pairs from
    ADMIN_TERMINALS on every listed address). Site addresses `https://<ip>:<port>` each with `tls internal` (IP SANs);
    optional `ADMIN_HOSTNAMES` for internal DNS names.
  - dari's admin listener is a **unix socket** (`ADMIN_SOCKET`, default `/run/dari-admin/admin.sock`, 0660) in a shared
    volume `admin_sock` instead of TCP: not reachable from other containers; X-Forwarded-For is trusted only on this
    socket. caddy-admin proxies `/api/*` to `unix//run/dari-admin/admin.sock`.
  - CSRF origins for the admin listener = every `https://<bind>` (+ hostnames); `ADMIN_PUBLIC_URL` dropped.
  - The public Caddy no longer has an admin site.
- (user clarification, 2026-12-13) What can be multiple is the **whitelist** (admin terminals), not necessarily the bind
  address. `ADMIN_TERMINALS` holds any number of entries (≤ 256), each `ip` or `ip@mac`; the same IP may appear with
  several MACs (e.g. wired + wireless NIC) and vice versa; IPv4 and IPv6; invalid entries → dari refuses to start with
  a clear error (fail closed). The caddy-admin/unix-socket design above is kept (it isolates the admin API and makes
  IP+MAC filtering a plain input-hook rule); ADMIN_BIND keeps list support but one address is the normal case.
