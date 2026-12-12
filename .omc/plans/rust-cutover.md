# DARI v2 — Rust / Python-free / Post-Quantum cutover (single cutover, branch `rust-cutover`)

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
  allowed_groups bigint[] null, created_at)
- oauth_codes(code_hash pk, client_id, user_id, redirect_uri, scope, nonce, code_challenge,
  code_challenge_method, auth_time, expires_at, used_at)
- oauth_tokens(token_hash pk, kind ('access','refresh'), client_id, user_id, scope, expires_at,
  revoked_at, parent_hash null)   -- opaque access + refresh tokens (refresh rotation, reuse detection)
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
  `{client_name, client_id, scopes:["openid","profile",…], user:{username,name}}` or 400 `{error}`.
- `POST /api/oauth/consent {request:"<original authorize query string>", approve:true|false}` (oidc) →
  `{redirect:"<absolute URL to send the browser to>"}`.
- `GET /api/oauth/clients` (admin) → `[{id, client_id, name, redirect_uris:[], post_logout_redirect_uris:[],
  is_public, require_mfa, skip_consent, allowed_groups:["groupname",…], created_at}]`
- `POST /api/oauth/clients {name, redirect_uris:[], post_logout_redirect_uris:[], is_public, require_mfa,
  skip_consent, allowed_groups:[names]}` → same object + `client_secret` (only for confidential clients,
  shown once). `PUT /api/oauth/clients {id, …same fields}` → `{success:true}`.
  `DELETE /api/oauth/clients?id=` → `{success:true}`. `POST /api/oauth/clients/rotate-secret {id}` →
  `{client_secret}`.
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
