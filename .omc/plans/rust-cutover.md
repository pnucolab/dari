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

# Phase 3 — Kerberos NFS + lab admins (decided 2026-12-13, supersedes the WireGuard NFS design)

User decisions: (1) Kerberos NFS with **DARI-managed gssproxy keytabs** (transparent for SSH keys / VS Code /
long jobs); (2) lab admins (= existing group admins) get root-like power over files whose group is their lab
group via **default ACLs + server-side root ops** (portal + `dari-lab` CLI); (3) **WireGuard removed**, NFS
encryption = `sec=krb5p` (AES-256, symmetric → quantum-resistant), per-share override krb5i/krb5.

## KDC
- MIT krb5 (Alpine `krb5-server`), service `kdc` (image `kdc/`, alpine:3). Realm `KRB5_REALM` (default:
  uppercase LDAP_DOMAIN). db2 backend in `./db/kdc` (`/var/lib/krb5kdc`), master key stash generated on first
  start (random). Publishes 88/tcp+udp (document firewalling to node IPs). kadmind NOT exposed.
- Enctypes: `aes256-cts-hmac-sha384-192 aes256-cts-hmac-sha1-96` only (permitted/supported/default); no
  rc4/des/aes128. Preauth required on all principals. `rdns=false`, `dns_canonicalize_hostname=false`.
- Principal management: the `agent` container (same image as dari; add `krb5` + `krb5-server` packages to the
  final stage, built FROM the same alpine as `kdc/`) mounts `./db/kdc` and runs `kadmin.local` via execve with
  argv (never a shell); principal names validated by regex before use. kdc.conf/krb5.conf generated by the kdc
  container into the shared volume.
- User principals `<linux username>@REALM` with **random keys** (`addprinc -randkey +requires_preauth`) — users
  never kinit with passwords; no password ever reaches Kerberos. Guests: no principal (no NFS).
  Created at account provisioning; deleted on removal; key rotated (`cpw -randkey`) monthly and whenever a user
  loses access to any node (old keytabs become useless).
- Host principals per server (domainname = FQDN): compute `host/<fqdn>`, `nfs/<fqdn>`; storage `nfs/<fqdn>`.

## Keytab distribution (node API, bearer key, over ML-KEM TLS)
- `GET /api/node/keytab` → binary keytab (application/octet-stream) with the node's host/nfs keys.
- `GET /api/node/user-keytabs` → JSON `{users:[{username, uid, keytab_b64}]}` for exactly the users allowed on
  that compute node (same rule as LDAP ACL visibility). Generated by agent jobs with `ktadd -norandkey`, cached
  encrypted (secretbox) in DB table `krb_keytabs(server_id, username null, kvno, keytab_enc, updated_at)`;
  regenerated on access/rotation changes. Nodes write `/var/lib/gssproxy/clients/<uid>.keytab` (0600 root)
  and remove keytabs of users no longer listed.
- Node config adds `krb5_realm`, `kdc` (host:port, = SITE_DOMAIN:88), `nfs_servers:[{fqdn, ip}]` (node-sync
  writes /etc/hosts entries; mounts use FQDNs), per-share `sec`.

## Compute node
- Packages: krb5-user, gssproxy, nfs-common, keyutils, acl. `/etc/krb5.conf` (realm, kdc, enctypes as above,
  rdns false), `/etc/gssproxy/24-nfs-client.conf`: `[service/nfs-client] mechs=krb5; cred_store=keytab:/etc/krb5.keytab;
  cred_store=ccache:FILE:/var/lib/gssproxy/clients/krb5cc_%U; cred_store=client_keytab:/var/lib/gssproxy/clients/%U.keytab;
  cred_usage=initiate; allow_any_uid=yes; trusted=yes; euid=0`, `GSS_USE_PROXY=yes` for rpc-gssd
  (`/etc/default/nfs-common` NEED_GSSD=yes or systemd drop-in). idmapd Domain = realm lowercased. autofs maps
  use `sec=krb5p` (or share's sec) and FQDNs. No WireGuard.
- `dari-lab` CLI (bash+curl+jq) → `POST /api/lab/ops` with a personal access token from `~/.config/dari/token`
  (0600, refuse if mode is wider).

## Storage node
- Packages: nfs-kernel-server, krb5-user, gssproxy, nslcd + libnss-ldapd (users/groups for idmap & group
  resolution, node bind DN like compute nodes), acl. `/etc/krb5.keytab` with `nfs/<fqdn>`. exports
  `sec=krb5p` (per share), `root_squash`, to compute node IPs (real IPs; no overlay). idmapd Domain as above.
- New static Rust binary `dari-node` (new workspace crate `server/crates/dari-node`, shipped in the storage .deb;
  build.sh extracts it from a docker build) running as a systemd service: long-polls
  `GET /api/storage/ops/next?wait=25` (bearer) and posts `POST /api/storage/ops/result {id, ok, error, detail}`.
  Executes as root with **openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)** relative to the
  export root (or /dari-home); never follows symlinks; `-xdev`-equivalent (don't cross mounts).
  Op kinds: `home.provision {username, uid, gid}`, `home.rename`, `home.archive_remove`, `home.transfer`
  (moved here from the DARI agent when a dari-home storage server is configured; the DARI agent keeps doing
  them on its local /dari-home only when no dari-home server is set), `lab.chown {path, recursive, uid}`,
  `lab.chgrp`, `lab.chmod {path, recursive, mode}` (strip setuid; setgid allowed only on dirs), `lab.rm`,
  `lab.fix_acl {path}` (setgid on dirs + `group:labadm-<lab>:rwx` access+default ACL + `group:<lab>:rwx`).
  **Every lab op applies only to entries whose gid == the lab group's gid** (others skipped and reported);
  chown target must be a member (primary or secondary) of the lab group; ops on anything outside exported
  share roots / dari-home refused. Results + counts audited (logs service "LabAdmin").

## Lab admins (DARI)
- Lab = linux group; lab admins = existing group_admins. For each lab group with ≥1 admin, LDAP posixGroup
  `labadm-<lab>` (gid from a reserved range 90000-99999 stored in DB `linux_groups.labadm_gid`) with memberUid =
  admins; regular group names may not start with `labadm-`.
- `POST /api/lab/ops {group, kind, path, recursive?, uid?/username?, mode?}`: requester must be an active admin
  of that group (or staff) and have **MFA within 12 h** (session mfa_at, or PAT created with recent MFA);
  path must be absolute, `^/[A-Za-z0-9._/@+-]+$`, no `..`, inside a known share mount_point or /home →
  translated to (storage server, export path) by DARI. Returns `{op_id}`; `GET /api/lab/ops?group=` lists recent
  ops with status. Rate limit 30/min/user.
- Personal access tokens: `POST /api/tokens {name, expires_days≤90}` (needs recent MFA) → token shown once;
  `GET /api/tokens`, `DELETE /api/tokens?id=`; table `api_tokens(id, user_id, name, token_hash, scopes
  ('lab'), created_at, expires_at, last_used_at)`. Bearer PAT accepted ONLY on `/api/lab/*`.
- SPA: "Lab files" page for group admins (form for ops + recent ops list) and a PAT section in the profile.

## Removal of WireGuard
Drop the node wireguard endpoint, `wg_psks`, servers.wg_* (migration), WG env, overlay logic, node package
WireGuard parts, nft guard if only for WG; NFS uses real IPs. Docs updated (README, CLAUDE.md, node READMEs):
Kerberos/gssproxy model, risk statement (root on a compute node can act as the users allowed on that node;
rogue hosts and other nodes cannot), KDC firewalling, kernel ≥ 6.3 for aes256-sha384 RPCSEC_GSS.

## Phase 3 REVISION (2026-12-13, binding — overrides conflicting parts of "Phase 3" above)
User decisions after the overhead comparison (measured per core: ChaCha20-Poly1305 ≈1.67 GB/s vs krb5p
AES-256-CBC+HMAC-SHA384 ≈0.47–0.63 GB/s):
- **Sites (buildings)**: admin page manages sites: `sites(id, name unique, nfs_subnet cidr)`; servers get
  `site_id` (nullable) and `nfs_ip inet` (the server's address/VIP on the site's private NFS network, must lie in
  nfs_subnet). A server without a site is treated as its own site.
- **Same site**: NFS over the private network, `sec=sys`, `root_squash`, no encryption, no Kerberos needed;
  mounts use the storage server's `nfs_ip`; exports list the compute nodes' `nfs_ip`s with `sec=sys`.
- **Different sites**: WireGuard + PSK tunnels ONLY between node pairs in different sites (no WG between
  same-site nodes), and NFS `sec=krb5` (authentication only; WireGuard provides encryption) over the overlay
  addresses. Exports list cross-site clients' overlay IPs with `sec=krb5`. One export line may mix both
  (`/path 192.168.10.5(sec=sys,…) 10.250.0.7(sec=krb5,…)`).
- So: **no krb5p** anywhere; per-share `sec` override is dropped. WireGuard is NOT removed (the "Removal of
  WireGuard" section above is void) — the existing overlay code is narrowed to cross-site peers.
- Kerberos (KDC, random-key user principals, gssproxy client keytabs, host/nfs keytabs) is used only for
  cross-site mounts: a compute node receives user keytabs only if it mounts at least one cross-site share, for
  the users allowed on it; storage nodes need `nfs/<fqdn>` keytabs only if they export to another site. The KDC
  is still always deployed (simple), port 88 reachable by nodes (document firewalling; nodes in other buildings
  reach it like LDAPS). krb5 `nfs/<fqdn>` hostnames: cross-site mounts use the storage server's FQDN, resolved
  by node-sync via /etc/hosts to its overlay address.
- Lab admins (ACL + server-side ops via `dari-node` on storage nodes + `dari-lab` CLI with PATs + portal page)
  apply unchanged, independent of site/sec. Home provisioning moves to the dari-home storage node's `dari-node`
  when a dari-home server is configured (DARI host no longer needs an NFS mount of homes).
- node config API: shares carry `{server_fqdn, address (nfs_ip or overlay ip), export_path, mount_point,
  sec ("sys"|"krb5")}`; storage config carries per-export client lists with `sec` per client. WireGuard endpoint
  returns only cross-site peers (and `{peers:[]}` when none — nodes then tear the interface down).

## Phase 3 FINAL (2026-12-13, binding — overrides "Phase 3" and "Phase 3 REVISION" where they conflict)
User decision: **no Kerberos at all** (no KDC, no principals, no keytabs, no gssproxy, no `sec=krb5*`).
- Sites/buildings as in the REVISION: `sites(id, name, nfs_subnet)`, servers `site_id`, `nfs_ip`.
- Same site: private network (nfs_ip / VIP), `sec=sys`, `root_squash`, no encryption.
- Different sites: WireGuard + PSK tunnels only between cross-site node pairs; NFS `sec=sys`, `root_squash`
  over the overlay addresses (WireGuard encrypts; PSK keeps it quantum-resistant).
- Exports list exactly the allowed clients' addresses (nfs_ip for same-site, overlay IP for cross-site);
  `root_squash` always enforced (already done), `no_root_squash`/`insecure` stripped.
- Lab admins: unchanged from Phase 3 (`labadm-<lab>` LDAP groups, default ACLs, `dari-node` root ops on
  storage nodes with openat2 RESOLVE_BENEATH|NO_SYMLINKS and gid==lab checks, `/api/lab/ops`, PATs only for
  `/api/lab/*`, MFA within 12 h, `dari-lab` CLI, portal "Lab files" page, audit). Home provisioning moves to the
  dari-home storage node's `dari-node` when a dari-home server is configured.
- Remaining risk to document: root on an allowed client can act as any uid on its mounts (sec=sys); mitigation
  = no sudo for regular users; lab admins get their power via ACLs/server-side ops, never sudo.

## Phase 3 FINAL — lab admin tooling (2026-12-13, binding; replaces PAT/portal-ops parts of Phase 3)
- ACLs for day-to-day access: `labadm-<lab>` LDAP posixGroup (gid range 90000–99999, members = the lab's group
  admins; regular group names may not start with `labadm-`). `labsudo fixperm` / DARI apply on the STORAGE node:
  setgid on dirs whose gid == lab gid, access + default ACL `group:labadm-<lab>:rwx`, `group:<lab>:rwx`,
  `mask::rwx`. Storage nodes run nslcd (node bind DN; users+groups readable) and `rpc.mountd --manage-gids` so
  server-side group resolution is used (AUTH_SYS 16-group limit). Document ACL limits (owner can strip ACLs,
  0600-created files get mask ---; fixperm repairs).
- **`labsudo`** (no PATs, no portal op form): compute-node CLI `labsudo <cmd>`: `chown [-R] user[:group] path…`
  (target user must be a member of the lab group), `chgrp [-R] group path…` (only to the lab group or its
  sub-groups? → only to the lab group itself), `chmod [-R] mode path…` (no setuid/sticky; setgid only on dirs),
  `rm [-r] path…`, `takeover [-R] path…` (chown to the calling admin), `fixperm path…`, `log` (recent ops).
  * CLI is unprivileged (static Rust, part of `dari-node` binary as multicall `labsudo`). It prompts for the
    LDAP password (no echo) unless a 5-minute timestamp for (uid, session/tty) is cached by the daemon.
  * Daemon `dari-node labd` (root, systemd socket `/run/dari/labsudo.sock`, 0666) identifies the caller with
    SO_PEERCRED (never trusts client-sent uid), verifies the password with an LDAP simple bind as the user over
    ldaps (PQ), maps each absolute path through the node's autofs/NFS mount table to (storage server,
    export path relative path) using the node config DARI provided, and calls DARI
    `POST /api/node/lab-op {uid, group, kind, args, targets:[{server_id, export_path, rel_path}]}` with the node
    bearer key. Then polls `GET /api/node/lab-op/{id}` until done and prints per-target results.
  * DARI checks: caller uid ↔ active user, user is admin of `group` (group_admins) — lab admins ONLY, portal staff are NOT allowed (they use real root on the storage node), group is a lab
    (has labadm group), targets lie in shares/homes visible to that node, rate limit 30/min/user; enqueues a
    storage op for each storage server; audit log (service "LabAdmin", one line per op with counts).
  * Storage node `dari-node ops` (root daemon, long-poll `GET /api/storage/ops/next?wait=25`, results
    `POST /api/storage/ops/result`): executes with openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|
    RESOLVE_NO_MAGICLINKS) from the export root, no crossing of mount points, acts only on entries whose
    gid == lab gid (except `takeover`/`chown` require gid == lab gid too), skips others and reports counts.
  * Home provisioning/rename/archive/transfer ops for the dari-home storage server use the same channel.
- Portal: lab admins see a read-only "Lab activity" view (audit of labsudo ops for their labs); admins assign
  lab admins as before (group admins).
- labsudo authorization (2026-12-13, user decision): ONLY the group admins of the lab, ONLY for entries whose gid ==
  that lab's gid. No staff bypass, no cross-lab use. Authorization is checked by DARI on EVERY op (the daemon's
  5-minute cache covers only the password prompt), so removing someone as lab admin takes effect immediately;
  the `labadm-<lab>` LDAP membership is synced on the same change. Regular members get `permission_denied`.

## Phase 3 FINAL — lab admin apt (2026-12-13, user request, binding)
- Servers get an owner lab: `servers.lab_group_id BIGINT NULL REFERENCES groups(id) ON DELETE SET NULL`, set by
  portal staff on the server admin page ("담당 연구실"). Only servers with an owner lab accept labsudo apt; shared
  servers (NULL) are staff-managed only.
- CLI on compute nodes: `labsudo apt install PKG…`, `labsudo apt remove PKG…`, `labsudo apt update`,
  `labsudo apt upgrade` (no other subcommands, no options passed through). `labsudo apt list` shows packages
  installed via labsudo. Package names `^[a-z0-9][a-z0-9+.-]{0,62}$` (no versions, paths, URLs, `.deb` files).
- Authorization (every call, no cache): DARI `POST /api/node/lab-op {uid, kind:"apt", action, packages}` from
  the node (bearer key) → caller is an active non-guest user who is a group admin of THIS server's owner lab;
  otherwise `permission_denied`. Rate limit 10/min/user. Audit service "LabAdmin" with server, action, packages,
  result. The approval is single-use and bound to (server, uid, action, package list); labd then runs apt
  locally and reports the result to `POST /api/node/lab-op/{id}/result`.
- Execution by `dari-node labd` (root) — never a shell, clean env (`DEBIAN_FRONTEND=noninteractive`,
  `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C.UTF-8`), `-o DPkg::Lock::Timeout=300`,
  `--no-install-recommends` off (default apt behaviour), output streamed back to the CLI over the socket:
  1. simulate first (`apt-get -s …`); refuse if the plan would REMOVE any package (install/upgrade) or remove
     a package not in `/var/lib/dari/labsudo-packages` (remove), if it touches a protected package (dari-*,
     nslcd, libnss-ldapd, libpam-ldapd, nfs-common, autofs, wireguard*, openssh-server, sudo, systemd*, linux-*,
     apt, dpkg, libc6, essential/required priority packages), or if any new package's candidate origin is not
     one of the node's configured signed repositories (no unsigned / `trusted=yes` sources; labsudo never edits
     sources.list).
  2. then the real run with `-y` only; `apt upgrade` = `apt-get -y --with-new-pkgs upgrade` (never
     dist-upgrade / full-upgrade).
  Installed names are appended to `/var/lib/dari/labsudo-packages` (root 0644).
- Risk note for docs: package maintainer scripts run as root, so this trusts the configured repositories, not the
  lab admin; packages may start network services (node firewall still applies). Staff add third-party repos
  (e.g. CUDA) by hand.

## Phase 3 FINAL — lab admins get real sudo on lab-owned compute nodes (2026-12-13, user decision; SUPERSEDES "lab admin apt")
User: lab admins should be able to do (almost) everything sudo can on their lab's machines. A restricted sudo
(command allow/deny lists) is not a security boundary, so this is FULL ROOT on those nodes; the design contains
the blast radius in the infrastructure instead.
- `servers.lab_group_id` (owner lab, set by staff) as in the apt section. Only COMPUTE nodes may have an owner
  lab; storage nodes and the DARI host never (API refuses). Server admin page shows a warning that the lab's
  admins become root there.
- dari-node node-sync writes `/etc/sudoers.d/dari-lab` (0440, `visudo -cf` checked before install, removed when
  the owner lab is cleared): `%labadm-<lab> ALL=(ALL:ALL) ALL`, `Defaults:%labadm-<lab> timestamp_timeout=5,
  use_pty, log_output` (password = LDAP password via PAM/nslcd). The `labsudo apt` subcommand is dropped
  (plain `sudo apt` instead). `labsudo` keeps only the storage-side file ops (chown/chgrp/chmod/rm/takeover/
  fixperm/log), because node root is root_squash-ed on NFS.
- Containment (required with this feature):
  1. Login on a lab-owned node only for members of the server's allowed groups (nslcd `pam_authz_search` /
     `filter passwd` by memberOf the allowed posixGroups); staff break-glass via the node's local root only.
  2. NFS exports to a lab-owned node: only the homes of users who may log in there and the shares whose group
     is one of the server's allowed groups (root on the node can `su` to any uid, sec=sys trusts the client).
     Same rule for every node in practice: exports are computed per client from allowed groups.
  3. Node API ceiling: a lab-owned node's bearer key can only request labsudo storage ops for ITS owner lab and
     only for uids that are admins of that lab (a forged uid cannot leave the lab). Node LDAP bind DN keeps
     read-only, no-password-attribute access.
  4. sudo session logs: node-sync forwards `sudo` journal entries (user, command) to DARI audit "LabAdmin"
     (best effort — root can tamper with the node; documented).
- Docs: users of other labs who are allowed on a lab-owned server are exposed to that lab's admins (processes,
  files on that node); keep shared machines without an owner lab.

## Phase 3 FINAL — shared servers (no owner lab) (2026-12-13, default unless the user changes it)
- Data on NFS (homes, lab shares) is the same from every node: lab admins manage their lab's files with
  `labsudo` from ANY node, shared ones included (authority follows the file's gid, not the machine).
- Local disks on shared servers: node-sync creates `/scratch/<lab>` (or the server's configured local data
  dirs) per allowed lab, owner root, gid = lab gid, 2770 + default ACLs. `labsudo` resolves local paths too:
  labd executes locally with the same openat2/gid==lab checks (only inside those lab dirs).
- System areas (/etc, /usr, /opt, services, other users' /tmp) on shared servers: staff only (node root / staff sudo).
- Packages on shared servers: `labsudo apt install|remove PKG…` creates a REQUEST (portal "Package requests",
  staff approve/reject); on approval the node runs it with the restricted-apt rules of the "lab admin apt"
  section (simulate first, no removals of other packages, protected list, signed repos only, no options).
  Requests are visible to the requesting lab's admins; audit "LabAdmin".
- Personal homes: the owner; departed users → lifecycle archive / staff `home.transfer` to a lab member.
