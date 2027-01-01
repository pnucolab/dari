# dari-client

Debian package that connects a server to DARI (formerly `dari-compute-node`):

1. **LDAP logins** (nslcd + pam_ldap) over post-quantum LDAPS — the building's **LDAP replica**
   (site satellite) first, the central DARI LDAP as failover
2. **NFS home directories and shares** (autofs), always by the servers' NFS IPs: within a site
   directly on the site's NFS network, to other buildings through the **site satellites**
   (static routes; the satellites run the site-to-site WireGuard tunnels, the node runs none)
3. **Lab admin tooling**: `nfssudo` (fixed file operations as root on the NFS server, only on the
   lab admin's own labs' entries), `sudo` for the admins of the server's **owner lab**, approved
   **package requests** on shared servers
4. **Local scratch** directory (like `/tmp`) with optional age-based purge
5. **Resource monitoring** with a bundled [all-smi](https://github.com/lablup/all-smi) (temperature, CPU, memory, GPUs; reported to DARI every 10 seconds)

Storage servers use the companion package [`dari-storage-node`](../storage-node/README.md).

## Requirements

- **Debian/Ubuntu with systemd** (also derivatives such as Pop!_OS). DARI's LDAPS server and API
  accept only TLS 1.3 with hybrid ML-KEM key exchange (X25519MLKEM768, …) and present ML-DSA-65
  certificates (LDAP). How the node gets there is the **transport** (`transport` in
  `/etc/dari/client.conf`: `auto` (default), `native` or `relay`):
  - **native** (OpenSSL ≥ 3.5 with a `libldap` built against it: Debian 13, Ubuntu 26.04 or
    newer): nslcd speaks LDAPS itself and node-sync uses curl.
  - **relay** (older systems: OpenSSL < 3.5, or libldap with GnuTLS, e.g. Ubuntu 22.04/24.04):
    the bundled static `dari-node` (rustls + aws-lc-rs) makes node-sync's API calls
    (`dari-node api`), and `dari-ldap-relay.service` (`dari-node ldap-relay`) carries nslcd's
    LDAP connections: nslcd connects to `ldap://127.0.0.1:16389…` (one local port per LDAP server,
    in failover order, listed in `/etc/dari/ldap-relay`), the relay connects to the LDAP servers
    over TLS 1.3 with ML-KEM only and checks their certificates against the pinned CA bundle
    `/etc/dari/ldap-ca.crt`. The relay runs as a dynamic user without capabilities and listens on
    127.0.0.1 only.

  `auto` picks native when `openssl version` is ≥ 3.5 and the `libldap` library links
  `libssl.so.3`, else relay; node-sync re-checks every minute (an OS upgrade switches to native
  and stops the relay).
- The node is registered in the DARI admin panel (**Admin > Servers**, type *compute* or
  *desktop*). Creating
  the server (or **Rotate key**) shows its API key **once**.
- The node has an NFS IP in its site (**Admin > Servers**; the site's subnet in **Admin >
  Sites**). Every server that mounts or exports NFS must belong to a site.
- Network: HTTPS to the DARI portal (`/api/node/*`), TCP 636 to the site satellite's NFS IP
  (LDAP replica) and to the central DARI LDAP, NFS (TCP 2049) to the storage servers' NFS IPs —
  same site directly, other sites via the own satellite (routes installed by node-sync).
- Login shells: users get the site's default shell (**Admin > Settings**, typically `/bin/zsh`)
  unless changed per user. The package depends on `zsh`; if the site uses another shell (fish,
  tcsh, …) install it on every compute node. node-sync logs a warning for any DARI user shell that
  is not installed (such users cannot log in).

## Installation

```bash
sudo apt install ./dari-client_2.6.0_amd64.deb
```

A server still on `dari-compute-node` < 2.3.0 is upgraded through 2.5.x first (its transitional
`dari-compute-node` package is no longer built since 2.6.0; once 2.3.0 or later is installed,
`sudo apt remove dari-compute-node` removes the empty package).
`/etc/dari/compute-node.conf` is moved to `/etc/dari/client.conf`.

**Automatic enrollment.** With the server's address in an enrollment range of DARI (Admin >
Enrollment IPs: a CIDR, `first-last` or one address, with the server type, allowed groups and owner
lab the server gets), the only question is the DARI server's address; leave the API key empty and
the package registers the server (`dari-node enroll`: the key is generated on the server, DARI gets
its SHA-256; the address is the one DARI's proxies report, so it cannot be claimed by a header).
A server registered by an admin is never taken over; one enrolled this way may enroll again
(reinstall) from the same address. Unattended:

```bash
echo "dari-client dari-client/api_url string dari.example.com" | sudo debconf-set-selections
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ./dari-client_2.6.0_amd64.deb
```

debconf asks for:

| question | meaning |
|---|---|
| `api_url` | the DARI server (`dari.example.com`) or its API URL (`https://dari.example.com/api`) |
| `api_key` | the node's API key (stored in `/etc/dari/api-key`, mode 0600; not kept in debconf); empty = enroll automatically |
| `ldap_uri` | optional override: space-separated `ldaps://host[:port]` URIs, tried in order (default: the URIs announced by DARI) |

Unattended installs can preseed `dari-client/api_url` (string) and
`dari-client/api_key` (password) with `debconf-set-selections`.

Reconfigure with `sudo dpkg-reconfigure dari-client` (or `dari-client-setup`). On
reconfigure two more questions appear: **re-pin the LDAP CAs** (only after the central DARI LDAP
CA was regenerated) and **rotate the LDAP service password**. An empty API key keeps the installed key.

## What it configures

### Synchronisation

`dari-update.timer` runs `/usr/lib/dari/client/node-sync` every minute (and `postinst` runs it
once). Every API call is

```
curl --proto =https --tlsv1.3 --curves X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 \
     -H "Authorization: Bearer <api key>" …
```

with the bearer header passed to curl on stdin, so the key never appears in a URL or in the
process list. `tls_groups` in `/etc/dari/client.conf` overrides the group list (only needed
if the DARI API sits behind a proxy with a different ML-KEM group set; classical groups are
refused by DARI anyway).

Every value received from the API is validated before it is written anywhere: DNs, LDAP URIs
(`ldaps://` + DNS name / IPv4 / bracketed IPv6 + optional port, nothing else), IPv4 addresses
(strict), route subnets (IPv4 network address with host bits zero, prefix 8–32), CA certificates
(CA:TRUE, at most 8), export paths and mount points (`^/[A-Za-z0-9._/-]+$`, no `..`, not `/`; mount points
must not be under `/bin /boot /dev /etc /home /lib* /proc /root /run /sbin /sys /usr /var /tmp`).
Invalid entries are skipped and logged (`journalctl -t dari-client`).

API endpoints used: `GET /api/node/config`, `POST /api/node/ldap-credential`; by `dari-node`: `/api/node/nfssudo/*`, `/api/node/ops/*`,
`POST /api/node/audit`.

### LDAP (nslcd)

`/etc/nslcd.conf` (mode 0600, regenerated by the sync):

- One `uri ldaps://…` line per entry of `ldap_uris` from the node config, in order: the
  building's satellite replica (`ldaps://<satellite NFS IP>`, once the site's satellite is
  registered) first, then the central DARI LDAP. nslcd fails over to the next URI
  (`bind_timelimit 5`). Fallbacks: `ldap_uri` from the API, then `ldaps://<API host>`. A local
  `ldap_uri` setting replaces the list.
- `ssl on`, **`tls_reqcert demand`**, `tls_cacertfile /etc/dari/ldap-ca.crt`
- **CA pinning:** `ldap_ca_pem` is a PEM bundle — the central DARI LDAP CA first, then the site
  replica's CA. The rule:
  - first configuration (or re-pin via `dpkg-reconfigure` / `node-sync --repin-ca`): the whole
    bundle is pinned and the **first certificate (the central CA) becomes the trust anchor**; its
    SHA-256 fingerprint is stored in `/etc/dari/ldap-ca.anchor`. Upgrades from 2.1.x take the
    single CA pinned by 2.1.x as the anchor.
  - later bundles are taken over automatically **only while they still contain the anchor**: site
    CAs may be added (satellite registered), renewed or removed, but a bundle without the pinned
    central CA is refused with a warning (`journalctl -t dari-client`) and the pinned bundle is
    kept until an admin re-pins.
  - every certificate must be a CA certificate (`CA:TRUE`), at most 8; anything else in the PEM
    is dropped, an invalid bundle is ignored.
  - Note: nslcd trusts each pinned CA for any host name, so the satellite's CA could vouch for a
    certificate of the central LDAP host name. A satellite holds a full replica (incl. password
    hashes) anyway; protect it like the central DARI host.
- **Per-node service account:** `binddn cn=node-<server id>,ou=nodes,<base>` with a random
  password from `POST /api/node/ldap-credential` (delivered once, stored in `/etc/dari/ldap-bind`,
  0600). The LDAP ACLs maintained by DARI let this DN (from this node's IP only) read just the
  users and groups allowed on this server (**Admin > Servers > Allowed groups**); users outside
  those groups are invisible on the node.
- **Client certificate (mutual TLS):** `dari-node client-cert` generates the node's own ML-DSA-65
  key (`/etc/dari/client.key`, 0640 root:nslcd; it never leaves the node) and sends only the
  public key to `POST /api/node/client-cert`. DARI signs a 7-day certificate (`CN=node-<id>`)
  with its node CA, which slapd trusts (`olcTLSCACertificate`); the sync renews it when less than
  5 days are left. nslcd presents it (`tls_cert` / `tls_key`; restarted on renewal) and so does
  `dari-ldap-relay` (picked up for the next connection). With `LDAP_TLS_VERIFY_CLIENT=demand` on
  the DARI host, machines without a certificate from DARI get no LDAPS session at all; a removed
  server can no longer renew.
- `nss_min_uid 70000` and a group filter `gidNumber>=70000`: DARI ids start at 70000, local system
  accounts and groups below stay separate.
- `pam_authc_ppolicy yes`: deactivated DARI accounts are locked by the LDAP password policy and
  cannot log in; repeated wrong passwords lock the account for 15 minutes.
- `/etc/nsswitch.conf`: `ldap` is appended to `passwd` and `group` (original saved as
  `/etc/nsswitch.conf.dari-backup`). PAM uses `libpam-ldapd` (no `pam_mkhomedir`: homes come
  from NFS).

### Login records

`/usr/share/pam-configs/dari-login` (enabled with `pam-auth-update --package`; interactive
sessions: `common-session`) runs `/usr/lib/dari/login-event` through `pam_exec` when a session
opens: ssh with a password or a key, the console, the desktop, `su`. It writes one record (user,
PAM service, remote host, tty, time) to `/var/spool/dari/logins`; system accounts (uid 1–999)
are skipped and it never fails a login. The sync sends the records to `POST /api/node/logins`
in batches and deletes them once stored (backlog capped at 5000); DARI logs them as service
`Linux` (**Admin > Logs**).

### Sites, satellites and routes

Servers are grouped into **sites** (Admin > Sites, one per building, each with its own
non-overlapping NFS subnet); every NFS participant has an NFS IP in its site's subnet, and every
building runs a **site satellite** (the `site/` stack: LDAP replica + site-to-site WireGuard
tunnels). NFS between buildings is routed, without NAT: node → own satellite → WireGuard →
remote satellite → storage server, so exports stay scoped to the clients' real NFS IPs.

The node config carries `routes: [{subnet, via}]` — each other site's subnet via the own
satellite's NFS IP. node-sync applies them every run:

- `ip route replace <subnet> via <via> proto 222` (table `main`); routes with protocol 222 that
  DARI no longer lists are deleted. **No other route is ever touched.**
- An entry is skipped (and logged) if the subnet is invalid, overlaps a network directly
  connected to this node, already has a route that is not DARI's, or if `via` is not on a
  directly connected network (or is the node's own address).
- The last good list is kept in `/var/lib/dari/routes` and re-applied when DARI is unreachable
  (e.g. after a reboot during a partition).

### When DARI or another building is unreachable

node-sync never tears anything down because DARI cannot be reached: nslcd configuration, CA
bundle, sudo rule, scratch settings and autofs maps stay as they are, and the routes are
re-applied from the last good list. During a building partition:

- keep working: logins and sudo (LDAP replica in the building), NFS within the building, and NFS
  to other buildings still reachable through their satellites;
- wait for the link: NFS to cut-off buildings, `nfssudo`, package requests, password changes,
  new users and deactivations. A user deactivated during the outage can still log in in the
  cut-off building until replication resumes.

### NFS (autofs)

- `/etc/auto.master.d/dari.autofs` + `/etc/dari/auto.home` + `/etc/dari/auto.dari.<hash>` maps.
- `<home_mount>/<user>` (`home_mount` default `/home`) is automounted from the DARI home server
  (`<home_server_address>:<home_root>/<user>`, `home_root` default `/dari-home`; the storage
  server exports each home separately, only to the nodes its user may log in to). Both come
  from Admin > NFS shares (home directory share and mount directory); another mount directory
  than `/home` follows the rules for share mount points, and the users' LDAP `homeDirectory`
  follows it.
  At first install existing local homes move from `/home/<user>` to `/home.local/<user>` (only
  when `/home` is a plain directory on the root file system, by rename: an automounted or NFS
  `/home`, and homes that are mount points or on other file systems, are left as they are)
  (`/etc/passwd` updated); removal moves them back.
- Shares (**Admin > NFS shares**) are mounted at their mount point when this node's allowed groups
  include the share's groups. The address comes from DARI (`address`, always the storage
  server's NFS IP; must be a valid IPv4 address, otherwise the share is skipped).
- Mount options: `mount_options` in the config file (default `rw,hard,timeo=600,retrans=2`,
  always `nfs4`); mounts with `same_site: false` additionally get `nconnect=4` (several TCP
  flows through the satellites' tunnel).
- Per share and for the homes, Admin > NFS shares can set the autofs options instead (presets for
  large files and for frequent small-file I/O, or any options under Advanced; `fstype=nfs4` is
  added unless `fstype=` is given).
- All NFS mounts are autofs maps, never `/etc/fstab`: an unreachable server does not block the
  boot. A mount point that `/etc/fstab` already mounts over NFS is left alone (logged).
- Every 10 minutes the NFS entries of `/etc/fstab` and of autofs maps not written by DARI are
  reported (`POST /api/node/mounts`); Admin > NFS shares lists them and imports one as a share.

Security note: exports use `sec=sys` with `root_squash`, so root on a compute node can act as
any uid whose files that node mounts. Exports are therefore scoped per node (shares to the nodes
whose groups may use them, homes to the nodes the user may log in to), and only the admins of a
server's owner lab get root on it (see below).

### nfssudo (lab admins)

`/usr/bin/nfssudo` (→ `/usr/lib/dari/dari-node`) lets the **admins of a lab** (group admins in
DARI; no staff bypass) run a fixed set of file operations **as root on the storage server**,
only on entries whose group is a lab they administer (on a server with an owner lab: only that
lab):

```
nfssudo chown [-R] USER[:GROUP] PATH...   # USER must be a member of the entry's lab
nfssudo chgrp [-R] GROUP PATH...          # GROUP must be a lab you administer
nfssudo chmod [-R] MODE PATH...           # octal <= 2777 or g+w,o-rwx; never setuid/sticky
nfssudo rm [-r] PATH...
nfssudo takeover [-R] PATH...             # make yourself the owner
nfssudo fixperm PATH...                   # setgid dirs + ACLs for the lab and its admins
nfssudo log | logout
```

The CLI talks to `dari-node labd` (root, socket-activated `dari-nfssudo.socket` at
`/run/dari/nfssudo.sock`, 0666), which identifies the caller by `SO_PEERCRED` and its session,
asks for the user's DARI password on `/dev/tty` (no echo, 3 attempts; DARI checks it with an
LDAP bind, ppolicy and rate limits apply) and caches the grant for 5 minutes per (user, session).
Paths are made absolute against the caller's working directory and normalised without resolving
symlinks (`..` is refused); DARI maps them to the storage server and export, and the storage
node executes the operation fd-based (`openat2` beneath the export root, no symlinks followed, no
mount crossing). Output: `changed N, skipped M (not your lab's group), errors K` plus the first
errors; exit status 0 only without errors. Every request is logged in DARI ("LabAdmin").

### Owner lab: sudo

If DARI assigns this server an **owner lab** (Admin > Servers; only labs among the server's
allowed groups), node-sync writes `/etc/sudoers.d/00-dari-lab` (0440, first in order so that the server's own rules, e.g. a local NOPASSWD rule, keep precedence, checked with `visudo -cf`
before it is moved into place; removed when the owner lab is cleared):

```
Defaults:%labadm-<lab> timestamp_timeout=5, use_pty, log_output
%labadm-<lab> ALL=(ALL:ALL) ALL
```

`labadm-<lab>` is an LDAP group maintained by DARI with the lab's admins; sudo authenticates via
PAM/nslcd with the DARI password. **The lab's admins are root on this server.**
`dari-sudo-forward.timer` (every minute) forwards sudo journal entries (`_COMM=sudo`) to
`POST /api/node/audit` (best effort; DARI keeps lines of the owner lab's users).

### Package requests (shared servers)

On servers without an owner lab, lab admins request packages in the portal and staff approve
them. `dari-node-ops.service` long-polls DARI (`/api/node/ops/next`) and runs approved
`apt.install` / `apt.remove` ops without a shell and with a cleared environment: first
`apt-get -s`; refused if an install would remove anything, a removal would remove a package not
installed through DARI (`/var/lib/dari/requested-packages`), a protected package would change
(`dari-*`, `nslcd`, `libnss-ldapd`, `libpam-ldapd`, `nfs-common`, `nfs-kernel-server`, `autofs`,
`wireguard*`, `openssh-*`, `sudo`, `systemd*`, `linux-image-*`, `linux-headers-*`, `apt`, `dpkg`,
`libc6`, Essential / Priority required), or a package would come from a source that is not
verified (`trusted=yes`, `allow-insecure=yes`, global `AllowUnauthenticated`/`AllowInsecure…`).
Then the real run (`--no-remove` for installs, `DPkg::Lock::Timeout=300`); output (≤ 16 KiB) goes
back to DARI.

### Scratch

The node config carries `scratch: {dir, purge_days}` (default `/scratch`, 0). node-sync creates
the directory and always enforces `root:root 1777` (like `/tmp`; a symlink or non-directory is
left alone and logged) and writes `/etc/dari/scratch`. `dari-scratch-purge.timer` (daily) runs
`find <dir> -xdev -mindepth 1 \( -atime +N -a -mtime +N \) -delete` when N > 0.

### all-smi

The package ships a static all-smi build (Apache-2.0, license in `/usr/share/doc/dari-client/all-smi.LICENSE`)
run by `dari-allsmi.service` as a dynamic user, with no TCP listener: metrics are served on
`/run/dari-allsmi/all-smi.sock`, and `dari-stats.service` (`/usr/lib/dari/client/stats-push`) posts
temperature, CPU and memory use and per-GPU utilization, memory and temperature to
`POST /api/node/stats` every 10 seconds. Integrated GPUs are reported with a flag
and left out of the server pages unless the server's advanced setting includes them.

### dari-node and its HTTPS client

`/usr/lib/dari/dari-node` is a static (musl) Rust binary built from `server/crates/dari-node`.
Its DARI client uses rustls with TLS 1.3 only and key exchange restricted to X25519MLKEM768,
SecP256r1MLKEM768 and SecP384r1MLKEM1024 (system CA roots; `tls_groups` may reorder or restrict
these, classical names are ignored — there is no classical fallback).

## Files

```
/etc/dari/client.conf      settings (api_url, ldap_uri, mount_options, tls_groups)
/etc/dari/api-key                API key (0600)
/etc/dari/ldap-ca.crt            pinned LDAP CA bundle (central CA + site replica CA)
/etc/dari/ldap-ca.anchor         SHA-256 fingerprint of the pinned central CA
/etc/dari/ldap-bind              per-node LDAP bind DN + password (0600)
/etc/dari/client.key, client.crt LDAPS client key (0640 root:nslcd) and certificate
/var/spool/dari/logins           login records waiting to be sent
/usr/share/pam-configs/dari-login, /usr/lib/dari/login-event  PAM session hook (login records)
/etc/dari/auto.home, auto.dari.* generated autofs maps
/etc/auto.master.d/dari.autofs   generated autofs master map
/etc/dari/scratch                scratch dir + purge days (for dari-scratch-purge)
/etc/sudoers.d/00-dari-lab       owner-lab sudo rule (0440), only with an owner lab
/etc/nslcd.conf                  generated (0600)
/var/lib/dari/routes             last good list of routes to the other sites ("subnet via")
/var/lib/dari/requested-packages packages installed through DARI package requests
/var/lib/dari/sudo-forward.cursor journal cursor of the sudo audit forwarder
/usr/lib/dari/client/node-sync  synchronisation script (+ common.sh)
/usr/lib/dari/dari-node          nfssudo / labd / ops / sudo-forward / scratch-purge
/usr/bin/nfssudo                 -> /usr/lib/dari/dari-node
/usr/lib/systemd/system/dari-update.{service,timer},
    dari-node-ops.service, dari-nfssudo.{socket,service}, dari-sudo-forward.{service,timer},
    dari-scratch-purge.{service,timer}
/usr/bin/dari-client-setup      = dpkg-reconfigure dari-client
```

## Upgrading from 2.1

2.1 ran a node-level WireGuard overlay. 2.2.0 drops it: the `postinst` disables
`wg-quick@dari`, deletes the `dari` WireGuard interface, `/etc/wireguard/dari.{conf,key}`, the
nftables table `inet dari_guard` and `dari-compute-guard.service`; `wireguard-tools` and
`nftables` are no longer dependencies (remove them with `apt autoremove` if nothing else needs
them). Upgrade the DARI server first and set up the site satellites; until a site's satellite is
registered, DARI sends no routes and no replica URI for it (same-site NFS and central LDAP keep
working).

## Upgrading from 1.x

1.x used anonymous LDAP reads, `tls_reqcert allow`, an EC LDAP CA bundled in the package and plain
NFS over the physical network. After the DARI server has been upgraded:

1. In **Admin > Servers**, rotate the node's API key if you want a new one (the old key keeps
   working).
2. `sudo apt install ./dari-client_2.2.1_amd64.deb` — the API key moves from the config file
   to `/etc/dari/api-key`, the new ML-DSA CA bundle is pinned from the API, the node gets its LDAP
   service account, and the maps switch to the NFS IPs from DARI (assign the node to a site with
   an NFS IP first).

## Building

```bash
./build.sh        # needs dpkg-deb and docker; writes dari-client_<version>_<arch>.deb
DARI_NODE_BIN=/path/to/dari-node ./build.sh   # use a prebuilt static dari-node instead
```

`build-dari-node.sh` builds `dari-node` in a `rust:alpine` container (musl, `+crt-static`, the
same toolchain as `server/Dockerfile`) from `../server`; the package architecture follows the
binary.

## Removal

`sudo apt remove dari-client` stops the timers and services, removes the owner-lab sudo
rule and the DARI routes (protocol 222), unmounts the automounts, restores `nsswitch.conf` and
`/home`. `purge` also deletes the API key, LDAP credential, pinned CA bundle and route list.

### Wake-on-LAN

node-sync keeps magic-packet wake (`ethtool -s <port> wol g`) on for the physical ports behind the
default route (through bridges, bonds and VLANs) and reports their permanent hardware addresses and
the network to `POST /api/node/nic`. An admin can then power the machine on from the server pages:
DARI queues a `wol.send` node op on a live node of the same network, which sends the magic packet
to the network's broadcast address. Wake-on-LAN must also be enabled in the BIOS (and ErP / deep
sleep off). The storage node package does the same.

### Alerts

DARI mails the system admins and the owner lab's admins when a compute or storage server stops
reporting (desktops may be switched off), when a report has fewer dedicated GPUs than seen before
(a driver that no longer loads), and when a GPU reaches the temperature limit; once more when it
clears. The limits are on the Servers page (0 turns an alert off). Editing a server forgets the
GPU count it learnt.

### Storage role

dari-client also serves storage nodes (formerly the dari-storage-node package): when DARI lists
the node as storage (server type *storage*, or the storage option of a compute / desktop server),
node-sync runs `/usr/lib/dari/client/storage-sync`, which installs `nfs-kernel-server` if needed
and keeps `/etc/exports.d/dari.exports` (the DARI shares and homes), `/etc/nfs.conf.d/dari.conf`
(mountd `manage-gids`) and the home root, and reports export candidates for the admin page. A
storage server skips the compute parts (sudo, scratch, autofs). `export_options` in
`/etc/dari/client.conf` sets the export options (root_squash, sec=sys and secure are enforced).
Installing the transitional `dari-storage-node` 3.0.0 moves a 2.x storage node over, keeping its
configuration, API key and exports; its local homes are never moved.

Every DARI user is visible on a storage node (the owners of the files it serves); only the
server's access groups (Servers page, access button) may log in there (nslcd
`pam_authz_search`; none = no DARI login, local accounts unaffected).
