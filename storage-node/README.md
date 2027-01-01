# dari-storage-node

Debian package for DARI storage servers: exports the NFS shares hosted on this server (and the
DARI home directories, if this server is the home server) to exactly the DARI compute nodes that
may use them — always to their NFS IPs: within a site directly, from other buildings routed
(without NAT) through the site satellites' WireGuard tunnels — always `sec=sys` with
`root_squash`. It also
executes the lab admins' `nfssudo` operations and DARI's home directory operations.

Compute nodes use [`dari-client`](../client/README.md).

## Requirements

- **Debian/Ubuntu with systemd.** The DARI API and LDAPS accept only TLS 1.3 with hybrid ML-KEM
  key exchange. With OpenSSL ≥ 3.5 (Debian 13, Ubuntu 26.04) the system TLS stack is used; older
  systems use the bundled `dari-node` for the API and `dari-ldap-relay.service` for LDAP — the
  same **transport** setting as the dari-client package (see its README).
- The server is registered in **Admin > Servers** as type *storage*; its API key is shown once.
  Set its site and NFS IP there (required for NFS).
- HTTPS to DARI, TCP 636 to the site satellite (LDAP replica) and the central DARI LDAP, NFS (TCP
  2049) from the compute nodes' NFS IPs (same site directly, other sites via the own satellite).
- The exported directories exist; the home root (`/dari-home` by default) is created if missing.
- A file system with POSIX ACLs (ext4, XFS; ZFS with `acltype=posixacl`) for `nfssudo fixperm`.

## Installation

```bash
sudo apt install ./dari-storage-node_2.2.0_amd64.deb
```

debconf asks for `api_url` (e.g. `https://dari.example.com/api`) and `api_key` (stored in
`/etc/dari/api-key`, 0600; not kept in debconf). Reconfigure with
`sudo dpkg-reconfigure dari-storage-node` (`dari-storage-setup`); an empty key keeps the current one.

## What it does

`dari-storage-update.timer` runs `/usr/lib/dari/storage/node-sync` every minute:

1. **LDAP** (`GET /api/node/config`, `POST /api/node/ldap-credential`): nslcd + libnss-ldapd with
   the same PQ-only LDAPS setup as compute nodes (site replica first, central as failover;
   pinned CA bundle with the central CA as anchor; per-node service account; `/etc/nslcd.conf`
   0600 — see the dari-client README for the pinning rule); `ldap` is appended to `passwd`/`group` in `/etc/nsswitch.conf`
   (original saved as `/etc/nsswitch.conf.dari-backup`). Storage nodes see all DARI users and
   groups (uid/gid ≥ 70000). Like dari-client it keeps an LDAPS client certificate
   (`/etc/dari/client.{key,crt}`, mutual TLS) and records logins through the `dari-login` PAM
   profile (see the dari-client README). Re-pin the CA or rotate the LDAP password with
   `/usr/lib/dari/storage/node-sync --repin-ca` / `--rotate-ldap-credential`.
2. **mountd**: `/etc/nfs.conf.d/dari.conf` sets `[mountd] manage-gids=y`, so the server resolves
   the groups of a client's user itself (sec=sys carries at most 16 groups).
3. **Routes** (`routes` in the node config): the other sites' subnets via this building's
   satellite, applied with `ip route replace … proto 222`; stale DARI routes are deleted, no
   other route is touched, entries whose gateway is not directly connected (or whose subnet
   overlaps a connected network or a non-DARI route) are skipped and logged. The replies to
   remote clients take these routes. The last good list (`/var/lib/dari/routes`) is re-applied
   when DARI is unreachable.
4. **Exports** (`GET /api/storage/config`): writes `/etc/exports.d/dari.exports` and runs
   `exportfs -ra`:
   - each share (`exports[].path`) to its `clients` — the compute nodes whose allowed groups may
     use the share (same rule as the compute node's own config);
   - with `dari_home`, **one export per user home** `<home_root>/<user>` to exactly the compute
     nodes the user may log in to (all nodes for unrestricted servers); homes that do not exist
     yet are exported on the run after `home.provision` created them. `home_root` itself and
     `<home_root>/.archive` are never exported.
   - Client addresses: always the compute node's NFS IP (`clients[].address`, must be valid
     IPv4, else the client is dropped). Remote clients arrive with their real address (the
     satellites route without NAT and forward only between site subnets), so the per-client
     scoping holds across buildings.
   - Options: `export_options` in `/etc/dari/storage-node.conf` (default
     `rw,sync,no_subtree_check,root_squash,sec=sys,secure`); `no_root_squash`, `insecure`,
     `secure`, `root_squash` and any `sec=` are always removed and
     `root_squash,sec=sys,secure` is appended. Paths must match `^/[A-Za-z0-9._/-]+$`, without
     `..`, not `/`. `/etc/exports` itself is left to the administrator.
5. **Export candidates** (`POST /api/storage/export-candidates`, every 10 minutes): the mount
   points of local file systems (ext3/4, XFS, ZFS, Btrfs; not `/`, `/boot`, `/usr`, `/var`,
   `/tmp`) with their first-level directories, and the paths in `/etc/exports`, at most 500.
   Admin > NFS shares offers them when a share is added.

### Node ops (`dari-node-ops.service`)

`/usr/lib/dari/dari-node ops --role storage` long-polls `GET /api/node/ops/next?wait=25` and
reports with `POST /api/node/ops/result`:

- **`nfs.chown|chgrp|chmod|rm|takeover|fixperm`** (lab admins' `nfssudo`): only below an export
  root that this node currently exports. The root is opened `O_PATH|O_DIRECTORY|O_NOFOLLOW`, every
  target with `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV)`;
  recursion walks directory fds and never crosses a mount; symlinks are never followed or changed
  (`rm` unlinks them, which does not follow them). An entry is only touched if its group (fstat
  on the opened fd) is one of the caller's lab gids (≥ 70000); everything else is counted as
  skipped. `chown` only to members of the entry's lab; `chmod` never leaves setuid/sticky and
  keeps setgid only on directories; `rm -r` removes a directory only if it is empty afterwards
  and its own group matches; a home directory itself is never removed. `fixperm` sets setgid on
  the lab's directories, an access ACL entry `group:labadm-<lab>` (`rwx` on directories, `rw`
  plus `x` if executable on files) and on directories the default ACL `group:<lab>:rwx`,
  `group:labadm-<lab>:rwx`, `mask::rwx` (POSIX ACL xattrs written directly, no setfacl).
- **`home.provision|rename|archive_remove|transfer`** on the DARI home server (instead of the DARI
  agent): only when the op's `home_root` is this node's home root; fd-based like the agent
  (skel copy without following symlinks, re-owning, `RENAME_NOREPLACE`); `archive_remove` writes
  `<home_root>/.archive/<user>[-<timestamp>].tar.gz` (root, 0700 directory) and removes the home
  without crossing mounts.

The client uses rustls, TLS 1.3 only, ML-KEM hybrid key exchange only (no classical fallback).

API calls of node-sync use `curl --proto =https --tlsv1.3 --curves X25519MLKEM768:…` with the
bearer key passed on stdin; all values are validated before use (see the dari-client README).

Security note: `sec=sys` means root on a compute node can act as any uid whose files that node
mounts. Exports are therefore scoped per node: shares to the nodes allowed to use them, homes to
the nodes their user may log in to; root on a lab-owned node (its lab admins) only sees that
node's mounts.

## Behaviour when DARI or another building is unreachable

node-sync never tears anything down because DARI cannot be reached: the exports, nslcd and the
CA bundle stay as they are (a failed `/api/node/config` or `/api/storage/config` leaves them
untouched) and the last good routes are re-applied. During a building partition, NFS within the
building and LDAP lookups (replica) keep working; clients in cut-off buildings, `nfssudo` and home
operations wait for the link.

## Upgrading

From 2.1: the node-level WireGuard overlay is gone. The `postinst` disables `wg-quick@dari`,
deletes the `dari` interface, `/etc/wireguard/dari.{conf,key}`, the nftables table
`inet dari_guard` and `dari-storage-guard.service`; `wireguard-tools` and `nftables` are no longer
dependencies. Set up the site satellites (see the main README) before relying on NFS between
buildings.
From 1.x: the `postinst` restores the original `/etc/exports` from `/etc/exports.dari-backup`,
moves the API key out of the config file and switches to `/etc/exports.d/dari.exports`.
From 2.0: the package now installs nslcd/libnss-ldapd (configured from DARI), mountd
`manage-gids`, the `dari-node-ops` service and per-user home exports; the old default
`export_options` gains `secure`. Upgrade the DARI server first.

## Files

```
/etc/dari/storage-node.conf      settings (api_url, ldap_uri, export_options, tls_groups)
/etc/dari/api-key                API key (0600)
/etc/dari/ldap-ca.crt            pinned LDAP CA bundle (central CA + site replica CA)
/etc/dari/ldap-ca.anchor         SHA-256 fingerprint of the pinned central CA
/etc/dari/ldap-bind              per-node LDAP bind DN + password (0600)
/etc/dari/client.key, client.crt LDAPS client key (0640 root:nslcd) and certificate
/var/spool/dari/logins           login records waiting to be sent
/etc/exports.d/dari.exports      generated exports
/etc/nfs.conf.d/dari.conf        mountd manage-gids
/etc/nslcd.conf                  generated (0600)
/var/lib/dari/routes             last good list of routes to the other sites ("subnet via")
/var/lib/dari/home-root          home root of this node (when it hosts the DARI homes)
/usr/lib/dari/storage/node-sync  synchronisation script (+ common.sh, shared with dari-client)
/usr/lib/dari/dari-node          node ops executor (static binary)
/usr/lib/systemd/system/dari-storage-update.{service,timer}, dari-node-ops.service
```

## Building

```bash
./build.sh        # copies common.sh from ../client, builds dari-node in docker, needs dpkg-deb
DARI_NODE_BIN=/path/to/dari-node ./build.sh   # use a prebuilt static dari-node instead
```

## Resource reports and Wake-on-LAN

As in dari-client: a bundled all-smi (`dari-allsmi.service`, local socket only) and
`dari-stats.service` report temperature, CPU and memory use and any GPUs every 10 seconds, and
node-sync keeps Wake-on-LAN on for the ports behind the default route and reports them.
