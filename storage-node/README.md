# dari-storage-node (transitional)

Storage nodes are served by **dari-client** since 2.7.0: the storage role (NFS exports of the DARI
shares and homes, mountd `manage-gids`, export candidates for the admin page) is switched on per
server in DARI (server type *storage*, or the storage option of a compute / desktop server), and
dari-client installs `nfs-kernel-server` when the role is on.

Installing this package on a storage node running dari-storage-node 2.x moves it to dari-client:
`/etc/dari/storage-node.conf` becomes `/etc/dari/client.conf` (with `export_options`), and the API
key, `/etc/exports.d/dari.exports`, `/etc/nfs.conf.d/dari.conf` and the home root stay as they are.
The local homes of a storage node are never moved. The package can be removed afterwards.
