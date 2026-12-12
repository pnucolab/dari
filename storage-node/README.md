# dari-storage-node

Debian package for DARI storage servers: exports the NFS shares hosted on this server (and the
DARI home directories, if this server is the home server) to the DARI compute nodes — **only over
a WireGuard overlay** with per-peer pre-shared keys, always with `root_squash`.

Compute nodes use [`dari-compute-node`](../compute-node/README.md).

## Requirements

- **Debian 13 / Ubuntu 26.04 or newer** (OpenSSL ≥ 3.5): the DARI API accepts only TLS 1.3 with
  hybrid ML-KEM key exchange. `preinst` refuses older systems.
- The server is registered in **Admin > Servers** as type *storage*; its API key is shown once.
- UDP `WG_PORT` (default 51820) open between this server and the compute nodes; HTTPS to DARI.
- The exported directories exist (e.g. `/dari-home` on the home server).

## Installation

```bash
sudo apt install ./dari-storage-node_2.0.0_all.deb
```

debconf asks for `api_url` (e.g. `https://dari.example.com/api`) and `api_key` (stored in
`/etc/dari/api-key`, 0600; not kept in debconf). Reconfigure with
`sudo dpkg-reconfigure dari-storage-node` (`dari-storage-setup`); an empty key keeps the current one.

## What it does

`dari-storage-update.timer` runs `/usr/lib/dari/storage/node-sync` every minute:

1. **WireGuard** (`POST /api/node/wireguard`): registers the node's public key, writes
   `/etc/wireguard/dari.conf` (0600) with the overlay address and the peers (compute nodes and
   other storage nodes, each with its own pre-shared key), applies changes with `wg syncconf` /
   `wg-quick@dari`. `/etc/dari/guard.nft` (loaded at boot by `dari-storage-guard.service`) drops
   packets with an overlay source address that did not come through the tunnel — essential
   because NFS `sec=sys` trusts the client address.
2. **Exports** (`GET /api/storage/config`): writes `/etc/exports.d/dari.exports` and runs
   `exportfs -ra`. Clients are WireGuard overlay addresses only (a physical address is mapped to
   the overlay address of the peer with that endpoint, otherwise dropped). Paths must match
   `^/[A-Za-z0-9._/-]+$`, without `..`, not `/`. Options come from `export_options` in
   `/etc/dari/storage-node.conf` (default `rw,sync,no_subtree_check,root_squash,sec=sys`);
   `no_root_squash` and `insecure` are always removed and `root_squash` is always added.
   `/etc/exports` itself is left to the administrator.

API calls use `curl --proto =https --tlsv1.3 --curves X25519MLKEM768:…` with the bearer key
passed on stdin; all values are validated before use (see the compute-node README).

Security note: `sec=sys` means root on any compute node can access files as any user. Do not give
users root/sudo on compute nodes.

## Upgrading from 1.x

1.x wrote `/etc/exports` directly (to physical compute IPs). The 2.x `postinst` restores the
original `/etc/exports` from `/etc/exports.dari-backup`, moves the API key out of the config file
and switches to `/etc/exports.d/dari.exports` with overlay addresses. Upgrade the compute nodes as
well; until a compute node has registered its WireGuard key it receives no exports.

## Files

```
/etc/dari/storage-node.conf      settings (api_url, export_options, tls_groups)
/etc/dari/api-key                API key (0600)
/etc/dari/guard.nft              nftables anti-spoofing table
/etc/exports.d/dari.exports      generated exports
/etc/wireguard/dari.{key,conf}   WireGuard key and configuration (0600)
/usr/lib/dari/storage/node-sync  synchronisation script (+ common.sh, shared with compute-node)
```

## Building

```bash
./build.sh        # copies common.sh from ../compute-node, needs dpkg-deb
```
