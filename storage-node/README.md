# dari-storage-node

Debian package for DARI storage servers: exports the NFS shares hosted on this server (and the
DARI home directories, if this server is the home server) to exactly the DARI compute nodes that
may use them — within a site over the site's private NFS network, between sites **only over a
WireGuard overlay** with per-peer pre-shared keys — always `sec=sys` with `root_squash`. It also
executes the lab admins' `nfssudo` operations and DARI's home directory operations.

Compute nodes use [`dari-compute-node`](../compute-node/README.md).

## Requirements

- **Debian 13 / Ubuntu 26.04 or newer** (OpenSSL ≥ 3.5): the DARI API and LDAPS accept only
  TLS 1.3 with hybrid ML-KEM key exchange. `preinst` refuses older systems; `postinst` checks that
  `libldap.so.2` links OpenSSL.
- The server is registered in **Admin > Servers** as type *storage*; its API key is shown once.
  For NFS within a site, set its site and NFS IP there.
- HTTPS to DARI, TCP 636 to the DARI LDAP server, NFS (TCP 2049) from the compute nodes of the
  same site, UDP `WG_PORT` (default 51820) to/from servers in other sites.
- The exported directories exist; the home root (`/dari-home` by default) is created if missing.
- A file system with POSIX ACLs (ext4, XFS; ZFS with `acltype=posixacl`) for `nfssudo fixperm`.

## Installation

```bash
sudo apt install ./dari-storage-node_2.1.0_amd64.deb
```

debconf asks for `api_url` (e.g. `https://dari.example.com/api`) and `api_key` (stored in
`/etc/dari/api-key`, 0600; not kept in debconf). Reconfigure with
`sudo dpkg-reconfigure dari-storage-node` (`dari-storage-setup`); an empty key keeps the current one.

## What it does

`dari-storage-update.timer` runs `/usr/lib/dari/storage/node-sync` every minute:

1. **LDAP** (`GET /api/node/config`, `POST /api/node/ldap-credential`): nslcd + libnss-ldapd with
   the same PQ-only LDAPS setup as compute nodes (pinned CA, per-node service account,
   `/etc/nslcd.conf` 0600); `ldap` is appended to `passwd`/`group` in `/etc/nsswitch.conf`
   (original saved as `/etc/nsswitch.conf.dari-backup`). Storage nodes see all DARI users and
   groups (uid/gid ≥ 70000). Re-pin the CA or rotate the LDAP password with
   `/usr/lib/dari/storage/node-sync --repin-ca` / `--rotate-ldap-credential`.
2. **mountd**: `/etc/nfs.conf.d/dari.conf` sets `[mountd] manage-gids=y`, so the server resolves
   the groups of a client's user itself (sec=sys carries at most 16 groups).
3. **WireGuard** (`POST /api/node/wireguard`): registers the node's public key; DARI returns
   peers only for servers in **other sites** (compute and storage), each with its own
   pre-shared key, and the MTU (`wg_mtu`, default 1420). `/etc/wireguard/dari.conf` (0600) is
   applied with `wg syncconf` / `wg-quick@dari`; without peers the interface is removed.
   `/etc/dari/guard.nft` (loaded at boot by `dari-storage-guard.service`) drops packets with an
   overlay source address that did not come through the tunnel — essential because NFS `sec=sys`
   trusts the client address.
4. **Exports** (`GET /api/storage/config`): writes `/etc/exports.d/dari.exports` and runs
   `exportfs -ra`:
   - each share (`exports[].path`) to its `clients` — the compute nodes whose allowed groups may
     use the share (same rule as the compute node's own config);
   - with `dari_home`, **one export per user home** `<home_root>/<user>` to exactly the compute
     nodes the user may log in to (all nodes for unrestricted servers); homes that do not exist
     yet are exported on the run after `home.provision` created them. `home_root` itself and
     `<home_root>/.archive` are never exported.
   - Client addresses: `same_site: true` → the compute node's NFS IP (must be valid IPv4);
     otherwise the overlay address of a current WireGuard peer, else the client is dropped.
   - Options: `export_options` in `/etc/dari/storage-node.conf` (default
     `rw,sync,no_subtree_check,root_squash,sec=sys,secure`); `no_root_squash`, `insecure`,
     `secure`, `root_squash` and any `sec=` are always removed and
     `root_squash,sec=sys,secure` is appended. Paths must match `^/[A-Za-z0-9._/-]+$`, without
     `..`, not `/`. `/etc/exports` itself is left to the administrator.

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
bearer key passed on stdin; all values are validated before use (see the compute-node README).

Security note: `sec=sys` means root on a compute node can act as any uid whose files that node
mounts. Exports are therefore scoped per node: shares to the nodes allowed to use them, homes to
the nodes their user may log in to; root on a lab-owned node (its lab admins) only sees that
node's mounts.

## Upgrading

From 1.x: the `postinst` restores the original `/etc/exports` from `/etc/exports.dari-backup`,
moves the API key out of the config file and switches to `/etc/exports.d/dari.exports`.
From 2.0: the package now installs nslcd/libnss-ldapd (configured from DARI), mountd
`manage-gids`, the `dari-node-ops` service and per-user home exports; the old default
`export_options` gains `secure`. Upgrade the DARI server first.

## Files

```
/etc/dari/storage-node.conf      settings (api_url, ldap_uri, export_options, tls_groups)
/etc/dari/api-key                API key (0600)
/etc/dari/ldap-ca.crt            pinned LDAP CA
/etc/dari/ldap-bind              per-node LDAP bind DN + password (0600)
/etc/dari/guard.nft              nftables anti-spoofing table
/etc/exports.d/dari.exports      generated exports
/etc/nfs.conf.d/dari.conf        mountd manage-gids
/etc/nslcd.conf                  generated (0600)
/etc/wireguard/dari.{key,conf}   WireGuard key and configuration (0600; conf only with peers)
/var/lib/dari/home-root          home root of this node (when it hosts the DARI homes)
/usr/lib/dari/storage/node-sync  synchronisation script (+ common.sh, shared with compute-node)
/usr/lib/dari/dari-node          node ops executor (static binary)
/usr/lib/systemd/system/dari-storage-update.{service,timer}, dari-storage-guard.service,
    dari-node-ops.service
```

## Building

```bash
./build.sh        # copies common.sh from ../compute-node, builds dari-node in docker, needs dpkg-deb
DARI_NODE_BIN=/path/to/dari-node ./build.sh   # use a prebuilt static dari-node instead
```
