//! Sites, addressing and NFS visibility (plan Phase 3 §2, §3, §5, Phase 4): one model shared by
//! `/api/node/config`, `/api/storage/config` and the nfssudo path mapping,
//! so a compute node mounts exactly what its storage servers export to it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;
use serde::Serialize;
use sqlx::{FromRow, PgConnection};

use crate::validate::{is_valid_abs_path, is_valid_nfssudo_path, is_valid_username};

pub const DEFAULT_HOME_ROOT: &str = "/dari-home";
pub const SETTING_HOME_SERVER: &str = "dari_home_server";
pub const SETTING_HOME_ROOT: &str = "dari_home_root";
/// NFS share whose export holds the homes (its storage server and path replace the two above)
pub const SETTING_HOME_SHARE: &str = "dari_home_share";
/// where nodes mount the homes, and users' home directory base (`<mount>/<user>`)
pub const SETTING_HOME_MOUNT: &str = "dari_home_mount";
pub const DEFAULT_HOME_MOUNT: &str = "/home";
/// advanced: autofs options of the home mount ('' = the node's default)
pub const SETTING_HOME_MOUNT_OPTIONS: &str = "dari_home_mount_options";

/// autofs mount options: `a,b=c,...` (no spaces, no map syntax), at most 512 characters
/// NFS export options of a share ('' = the node default); `sec=` other than sys is refused.
pub fn valid_export_options(o: &str) -> bool {
    o.len() <= 512
        && o.bytes().all(|c| c.is_ascii_alphanumeric() || b"=,_-".contains(&c))
        && !o.starts_with('-')
        && o.split(',').all(|x| !x.starts_with("sec=") || x == "sec=sys")
}

pub fn valid_mount_options(o: &str) -> bool {
    o.len() <= 512 && o.bytes().all(|c| c.is_ascii_alphanumeric() || b"=,._:-".contains(&c)) && !o.starts_with('-')
}

#[derive(Clone, Debug, FromRow)]
pub struct Srv {
    pub id: i64,
    pub domainname: String,
    #[sqlx(try_from = "IpNet")]
    pub ip: Addr,
    pub server_type: String,
    pub site_id: Option<i64>,
    pub nfs_ip: Option<IpNet>,
    pub lab_group_id: Option<i64>,
    pub scratch_dir: String,
    pub scratch_purge_days: i32,
    /// exports NFS shares (storage servers, and compute / desktop servers with the storage role)
    pub storage: bool,
}

/// `inet` column as a bare address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Addr(pub IpAddr);
impl From<IpNet> for Addr {
    fn from(n: IpNet) -> Self {
        Addr(n.addr())
    }
}

pub const SRV_COLS: &str = "id, domainname, ip, server_type, site_id, nfs_ip, lab_group_id,
    scratch_dir, scratch_purge_days, storage";

impl Srv {
    pub fn ip(&self) -> IpAddr {
        self.ip.0
    }
    pub fn nfs(&self) -> Option<IpAddr> {
        self.nfs_ip.map(|n| n.addr())
    }
    pub fn is_compute(&self) -> bool {
        matches!(self.server_type.as_str(), "compute" | "desktop")
    }
    pub fn is_storage(&self) -> bool {
        self.storage || self.server_type == "storage"
    }
}

/// Both servers are in the same site and both have a private NFS address there. A server without
/// a site (or without an NFS address) is in a site of its own.
pub fn same_site(a: &Srv, b: &Srv) -> bool {
    a.site_id.is_some() && a.site_id == b.site_id && a.nfs_ip.is_some() && b.nfs_ip.is_some()
}

/// Address `viewer` uses to reach `target`: always the private NFS address (Phase 4: other sites
/// are reached through the site satellites, routed without NAT). `None` while it is not set.
pub fn address_for(target: &Srv, _viewer: &Srv) -> Option<IpAddr> {
    target.nfs()
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Client {
    pub address: String,
    pub same_site: bool,
}

#[derive(Clone, Debug)]
pub struct Share {
    pub id: i64,
    pub name: String,
    pub server_ip: IpAddr,
    pub export_path: String,
    pub mount_point: String,
    pub mount_options: String,
    pub export_options: String,
    pub groups: Vec<i64>,
    pub servers: Vec<i64>,
}

#[derive(Clone, Debug)]
pub struct Acct {
    pub username: String,
    pub uid: i32,
    pub gid: Option<i32>,
    pub group_id: Option<i64>,
}

#[derive(Clone, Debug, Default)]
pub struct Topology {
    pub servers: Vec<Srv>,
    /// server id -> allowed group ids (missing/empty = unrestricted)
    pub allowed: HashMap<i64, Vec<i64>>,
    pub shares: Vec<Share>,
    pub home_server: Option<i64>,
    pub home_root: String,
    /// where nodes mount the homes (default `/home`)
    pub home_mount: String,
    pub accounts: Vec<Acct>,
    /// group id -> secondary member user names
    pub members: HashMap<i64, HashSet<String>>,
}

/// Successful nfssudo path mapping: `rel_path` (`.` = the root itself) below `rel_root` on `server_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapped {
    pub server_id: i64,
    pub rel_root: String,
    pub rel_path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapErr {
    InvalidPath,
    NotNfsPath,
}

/// Lexical components of a validated absolute path (`.` and empty components dropped).
fn components(path: &str) -> Option<Vec<&str>> {
    if !is_valid_nfssudo_path(path) {
        return None;
    }
    Some(path.split('/').filter(|c| !c.is_empty() && *c != ".").collect())
}

fn rel(comps: &[&str]) -> String {
    if comps.is_empty() { ".".to_string() } else { comps.join("/") }
}

pub fn clean_root(p: &str) -> String {
    let t = p.trim_end_matches('/');
    if t.is_empty() { "/".to_string() } else { t.to_string() }
}

impl Topology {
    pub fn server(&self, id: i64) -> Option<&Srv> {
        self.servers.iter().find(|s| s.id == id)
    }

    fn allowed_of(&self, node: &Srv) -> &[i64] {
        self.allowed.get(&node.id).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Share visible to (mounted by) `node`: share groups ∩ server allowed groups (if both are
    /// restricted) and the share's server list (if any).
    pub fn share_visible(&self, share: &Share, node: &Srv) -> bool {
        let allowed = self.allowed_of(node);
        let groups_ok = allowed.is_empty() || share.groups.is_empty() || share.groups.iter().any(|g| allowed.contains(g));
        let servers_ok = share.servers.is_empty() || share.servers.contains(&node.id);
        groups_ok && servers_ok
    }

    /// Storage server that exports a share (matched by its physical IP).
    pub fn share_server(&self, share: &Share) -> Option<&Srv> {
        self.servers
            .iter()
            .find(|s| s.ip() == share.server_ip && s.is_storage())
            .or_else(|| self.servers.iter().find(|s| s.ip() == share.server_ip))
    }

    /// May `username` log in to `node` (same rule as `allowed_users` in the node config)?
    pub fn user_allowed(&self, node: &Srv, acct: &Acct) -> bool {
        let allowed = self.allowed_of(node);
        allowed.is_empty()
            || acct.group_id.is_some_and(|g| allowed.contains(&g))
            || allowed.iter().any(|g| self.members.get(g).is_some_and(|m| m.contains(&acct.username)))
    }

    pub fn account(&self, username: &str) -> Option<&Acct> {
        self.accounts.iter().find(|a| a.username == username)
    }

    pub fn home_server(&self) -> Option<&Srv> {
        self.home_server.and_then(|id| self.server(id))
    }

    fn valid_share(share: &Share) -> bool {
        is_valid_abs_path(&share.export_path) && is_valid_abs_path(&share.mount_point)
    }

    /// Shares `node` mounts, with the storage server and the address to use.
    pub fn node_shares(&self, node: &Srv) -> Vec<(&Share, &Srv, Option<IpAddr>)> {
        self.shares
            .iter()
            .filter(|s| Self::valid_share(s) && self.share_visible(s, node))
            .filter_map(|s| {
                let storage = self.share_server(s)?;
                Some((s, storage, address_for(storage, node)))
            })
            .collect()
    }

    /// Compute clients of `storage` that see `pred`, as `{address, same_site}` (sorted, unique).
    fn clients<F: Fn(&Srv) -> bool>(&self, storage: &Srv, pred: F) -> Vec<Client> {
        let mut out: BTreeMap<String, bool> = BTreeMap::new();
        for c in self.servers.iter().filter(|c| c.is_compute() && pred(c)) {
            if let Some(a) = address_for(c, storage) {
                out.insert(a.to_string(), same_site(c, storage));
            }
        }
        out.into_iter().map(|(address, same_site)| Client { address, same_site }).collect()
    }

    /// Share exports of `storage`: `(export path, clients)`.
    pub fn share_exports(&self, storage: &Srv) -> Vec<(String, Vec<Client>)> {
        self.share_exports_with_options(storage).into_iter().map(|(p, c, _)| (p, c)).collect()
    }

    /// `(export root, clients, export options)` of the shares served by `storage`.
    pub fn share_exports_with_options(&self, storage: &Srv) -> Vec<(String, Vec<Client>, String)> {
        self.shares
            .iter()
            .filter(|s| Self::valid_share(s) && self.share_server(s).is_some_and(|x| x.id == storage.id))
            .map(|s| (clean_root(&s.export_path), self.clients(storage, |c| self.share_visible(s, c)), s.export_options.clone()))
            .collect()
    }

    /// Per-user home exports of the dari-home server: `(account, clients)` for accounts with a
    /// primary group. Empty when `storage` is not the dari-home server.
    pub fn home_exports(&self, storage: &Srv) -> Vec<(&Acct, Vec<Client>)> {
        if self.home_server != Some(storage.id) {
            return vec![];
        }
        self.accounts
            .iter()
            .filter(|a| a.gid.is_some() && is_valid_username(&a.username))
            .map(|a| (a, self.clients(storage, |c| self.user_allowed(c, a))))
            .collect()
    }

    /// Map an absolute path on compute `node` to (storage server, export root, relative path) using
    /// the node's own view: its visible shares (longest mount point wins), then `/home/<user>` for
    /// users allowed on the node when a dari-home server is configured.
    pub fn map_path(&self, node: &Srv, path: &str) -> Result<Mapped, MapErr> {
        let comps = components(path).ok_or(MapErr::InvalidPath)?;
        let mut best: Option<(usize, Mapped)> = None;
        for (share, storage, _) in self.node_shares(node) {
            let mp: Vec<&str> = share.mount_point.split('/').filter(|c| !c.is_empty()).collect();
            if mp.is_empty() || comps.len() < mp.len() || comps[..mp.len()] != mp[..] {
                continue;
            }
            if best.as_ref().is_some_and(|(n, _)| *n >= mp.len()) {
                continue;
            }
            best = Some((
                mp.len(),
                Mapped { server_id: storage.id, rel_root: clean_root(&share.export_path), rel_path: rel(&comps[mp.len()..]) },
            ));
        }
        if let Some((_, m)) = best {
            return Ok(m);
        }
        let hm: Vec<&str> = self.home_mount.split('/').filter(|c| !c.is_empty()).collect();
        let n = hm.len();
        if n > 0
            && comps.len() >= n + 1
            && comps[..n] == hm[..]
            && let Some(home) = self.home_server()
            && let Some(acct) = self.account(comps[n])
            && is_valid_username(&acct.username)
            && self.user_allowed(node, acct)
        {
            return Ok(Mapped {
                server_id: home.id,
                rel_root: format!("{}/{}", clean_root(&self.home_root), acct.username),
                rel_path: rel(&comps[n + 1..]),
            });
        }
        Err(MapErr::NotNfsPath)
    }

    /// Load everything from the DB.
    pub async fn load(conn: &mut PgConnection) -> sqlx::Result<Topology> {
        let servers: Vec<Srv> =
            sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {SRV_COLS} FROM servers ORDER BY id"))).fetch_all(&mut *conn).await?;
        let mut allowed: HashMap<i64, Vec<i64>> = HashMap::new();
        let rows: Vec<(i64, i64)> =
            sqlx::query_as("SELECT server_id, group_id FROM server_allowed_groups").fetch_all(&mut *conn).await?;
        for (s, g) in rows {
            allowed.entry(s).or_default().push(g);
        }
        type ShareRow = (i64, String, IpNet, String, String, String, String, Option<Vec<i64>>, Option<Vec<i64>>);
        let share_rows: Vec<ShareRow> = sqlx::query_as(
            "SELECT n.id, n.name, n.server_ip, n.export_path, n.mount_point, n.mount_options, n.export_options,
                    (SELECT array_agg(group_id) FROM nfs_share_groups ng WHERE ng.share_id = n.id),
                    (SELECT array_agg(server_id) FROM nfs_share_servers ns WHERE ns.share_id = n.id)
             FROM nfs_shares n ORDER BY n.id",
        )
        .fetch_all(&mut *conn)
        .await?;
        let shares = share_rows
            .into_iter()
            .map(|(id, name, ip, export_path, mount_point, mount_options, export_options, groups, servers)| Share {
                id,
                name,
                server_ip: ip.addr(),
                export_path,
                mount_point,
                mount_options,
                export_options,
                groups: groups.unwrap_or_default(),
                servers: servers.unwrap_or_default(),
            })
            .collect();
        let (home_server, home_root) = home_setting(&mut *conn).await?;
        let home_mount = home_mount(&mut *conn).await?;
        // the home share is mounted as the homes, not as a share
        let home_share = home_share(&mut *conn).await?;
        let mut shares: Vec<Share> = shares;
        shares.retain(|s| Some(s.id) != home_share);
        let acct_rows: Vec<(String, i32, Option<i32>, Option<i64>)> = sqlx::query_as(
            "SELECT l.username, l.uid, g.gid, l.group_id FROM linux_accounts l
             LEFT JOIN linux_groups g ON g.id = l.group_id ORDER BY l.username",
        )
        .fetch_all(&mut *conn)
        .await?;
        let accounts =
            acct_rows.into_iter().map(|(username, uid, gid, group_id)| Acct { username, uid, gid, group_id }).collect();
        let mut members: HashMap<i64, HashSet<String>> = HashMap::new();
        let rows: Vec<(i64, String)> =
            sqlx::query_as("SELECT group_id, username FROM linux_group_members").fetch_all(&mut *conn).await?;
        for (g, u) in rows {
            members.entry(g).or_default().insert(u);
        }
        Ok(Topology { servers, allowed, shares, home_server, home_root, home_mount, accounts, members })
    }
}

/// (dari-home server id, its home export root).
pub async fn home_setting(conn: &mut PgConnection) -> sqlx::Result<(Option<i64>, String)> {
    // a chosen NFS share: its storage server (by address) and export path
    if let Some(share) = home_share(&mut *conn).await? {
        let row: Option<(IpNet, String)> = sqlx::query_as("SELECT server_ip, export_path FROM nfs_shares WHERE id = $1")
            .bind(share)
            .fetch_optional(&mut *conn)
            .await?;
        if let Some((ip, path)) = row {
            let server: Option<i64> = sqlx::query_scalar(
                "SELECT id FROM servers WHERE storage AND (host(ip) = host($1) OR host(nfs_ip) = host($1)) ORDER BY id LIMIT 1",
            )
            .bind(ip)
            .fetch_optional(&mut *conn)
            .await?;
            let root = clean_root(path.trim());
            if is_valid_abs_path(&root) {
                return Ok((server, root));
            }
        }
    }
    let id = crate::db::get_setting(&mut *conn, SETTING_HOME_SERVER).await?.and_then(|v| v.trim().parse().ok());
    let root = crate::db::get_setting(&mut *conn, SETTING_HOME_ROOT)
        .await?
        .map(|r| clean_root(r.trim()))
        .filter(|r| is_valid_abs_path(r))
        .unwrap_or_else(|| DEFAULT_HOME_ROOT.to_string());
    Ok((id, root))
}

/// The NFS share chosen for the homes, if any.
pub async fn home_share(conn: &mut PgConnection) -> sqlx::Result<Option<i64>> {
    Ok(crate::db::get_setting(&mut *conn, SETTING_HOME_SHARE).await?.and_then(|v| v.trim().parse().ok()))
}

/// Where nodes mount the homes.
pub async fn home_mount(conn: &mut PgConnection) -> sqlx::Result<String> {
    Ok(crate::db::get_setting(&mut *conn, SETTING_HOME_MOUNT)
        .await?
        .map(|r| clean_root(r.trim()))
        .filter(|r| valid_home_mount(r))
        .unwrap_or_else(|| DEFAULT_HOME_MOUNT.to_string()))
}

/// `/home`, or a directory that does not shadow a system directory.
pub fn valid_home_mount(p: &str) -> bool {
    if p == DEFAULT_HOME_MOUNT {
        return true;
    }
    if !is_valid_abs_path(p) || p == "/" {
        return false;
    }
    let top = p.trim_start_matches('/').split('/').next().unwrap_or_default();
    !matches!(
        top,
        "bin" | "boot" | "dev" | "etc" | "home" | "lib" | "lib32" | "lib64" | "libx32" | "proc" | "root" | "run" | "sbin"
            | "sys" | "usr" | "var" | "tmp" | "snap" | "lost+found"
    )
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn srv(id: i64, kind: &str, site: Option<i64>, nfs: Option<&str>) -> Srv {
        Srv {
            id,
            domainname: format!("s{id}"),
            ip: Addr(format!("192.0.2.{id}").parse().unwrap()),
            server_type: kind.into(),
            site_id: site,
            nfs_ip: nfs.map(|n| IpNet::from(n.parse::<IpAddr>().unwrap())),
            lab_group_id: None,
            scratch_dir: "/scratch".into(),
            scratch_purge_days: 0,
            storage: kind == "storage",
        }
    }

    /// storage 1 (site 1), storage 2 (site 2), compute 3 (site 1, restricted to group 10),
    /// compute 4 (site 2), compute 5 (site 1 but no nfs ip, unrestricted)
    pub fn sample() -> Topology {
        let servers = vec![
            srv(1, "storage", Some(1), Some("192.168.1.1")),
            srv(2, "storage", Some(2), Some("192.168.2.2")),
            srv(3, "compute", Some(1), Some("192.168.1.3")),
            srv(4, "compute", Some(2), Some("192.168.2.4")),
            srv(5, "compute", Some(1), None),
        ];
        let share = |id: i64, ip: &str, export: &str, mp: &str, groups: Vec<i64>, servers: Vec<i64>| Share {
            id,
            name: format!("sh{id}"),
            server_ip: ip.parse().unwrap(),
            export_path: export.into(),
            mount_point: mp.into(),
            mount_options: String::new(),
            export_options: String::new(),
            groups,
            servers,
        };
        Topology {
            servers,
            allowed: HashMap::from([(3, vec![10])]),
            shares: vec![
                share(1, "192.0.2.1", "/export/lab-a", "/data/lab-a", vec![10], vec![]),
                share(2, "192.0.2.1", "/export/lab-b", "/data/lab-b", vec![11], vec![]),
                share(3, "192.0.2.2", "/srv/pub/", "/data", vec![], vec![]),
                share(4, "192.0.2.2", "/srv/only4", "/data/only4", vec![], vec![4]),
            ],
            home_server: Some(1),
            home_root: "/dari-home".into(),
            home_mount: "/home".into(),
            accounts: vec![
                Acct { username: "alice".into(), uid: 70001, gid: Some(70010), group_id: Some(10) },
                Acct { username: "bob".into(), uid: 70002, gid: Some(70011), group_id: Some(11) },
                Acct { username: "carol".into(), uid: 70003, gid: Some(70011), group_id: Some(11) },
                Acct { username: "dave".into(), uid: 70004, gid: None, group_id: None },
            ],
            members: HashMap::from([(10, HashSet::from(["carol".to_string()]))]),
        }
    }

    #[test]
    fn same_site_addressing() {
        let t = sample();
        let (s1, s2, c3, c4, c5) = (t.server(1).unwrap(), t.server(2).unwrap(), t.server(3).unwrap(), t.server(4).unwrap(), t.server(5).unwrap());
        assert!(same_site(s1, c3));
        assert!(!same_site(s1, c4));
        assert!(!same_site(s1, c5), "no nfs ip -> own site");
        assert!(!same_site(s2, c3), "other site");
        assert!(same_site(s2, c4));
        let lone = srv(6, "compute", None, Some("192.168.9.6"));
        assert!(!same_site(&lone, s1), "no site -> own site");
        // always the private NFS address: other sites are routed through the satellites
        assert_eq!(address_for(s1, c3).unwrap().to_string(), "192.168.1.1");
        assert_eq!(address_for(c3, s1).unwrap().to_string(), "192.168.1.3");
        assert_eq!(address_for(s1, c4).unwrap().to_string(), "192.168.1.1");
        assert_eq!(address_for(c4, s1).unwrap().to_string(), "192.168.2.4");
        assert_eq!(address_for(c5, s1), None, "no nfs ip -> no NFS address");
    }

    #[test]
    fn export_visibility_matches_node_config() {
        let t = sample();
        let s1 = t.server(1).unwrap();
        let s2 = t.server(2).unwrap();
        let ex1 = t.share_exports(s1);
        assert_eq!(ex1.len(), 2);
        // lab-a: restricted node 3 (group 10, same site) + unrestricted 4 (other site); 5 has no nfs ip
        assert_eq!(ex1[0].0, "/export/lab-a");
        assert_eq!(
            ex1[0].1,
            vec![
                Client { address: "192.168.1.3".into(), same_site: true },
                Client { address: "192.168.2.4".into(), same_site: false },
            ]
        );
        // lab-b: not visible to node 3 (allowed group 10 only)
        assert!(!ex1[1].1.iter().any(|c| c.address == "192.168.1.3"));
        let ex2 = t.share_exports(s2);
        assert_eq!(ex2[1].0, "/srv/only4");
        assert_eq!(ex2[1].1, vec![Client { address: "192.168.2.4".into(), same_site: true }]);
        // every export client sees the share in its own node config
        for storage in [s1, s2] {
            for (path, clients) in t.share_exports(storage) {
                for node in t.servers.iter().filter(|s| s.is_compute() && s.nfs().is_some()) {
                    let exported = clients.iter().any(|c| Some(c.address.parse().unwrap()) == address_for(node, storage));
                    let mounted = t.node_shares(node).iter().any(|(sh, st, _)| st.id == storage.id && clean_root(&sh.export_path) == path);
                    assert_eq!(exported, mounted, "{path} node {}", node.id);
                }
            }
        }
    }

    #[test]
    fn home_exports_per_user() {
        let t = sample();
        let s1 = t.server(1).unwrap();
        assert!(t.home_exports(t.server(2).unwrap()).is_empty());
        let homes = t.home_exports(s1);
        let names: Vec<&str> = homes.iter().map(|(a, _)| a.username.as_str()).collect();
        assert_eq!(names, vec!["alice", "bob", "carol"], "no primary group -> no export");
        let of = |n: &str| homes.iter().find(|(a, _)| a.username == n).unwrap().1.iter().map(|c| c.address.clone()).collect::<Vec<_>>();
        assert_eq!(of("alice"), vec!["192.168.1.3", "192.168.2.4"]);
        assert_eq!(of("bob"), vec!["192.168.2.4"]);
        assert_eq!(of("carol"), vec!["192.168.1.3", "192.168.2.4"], "secondary member of group 10");
    }

    #[test]
    fn path_mapping() {
        let t = sample();
        let c3 = t.server(3).unwrap();
        let c4 = t.server(4).unwrap();
        let m = |n: &Srv, p: &str| t.map_path(n, p);
        assert_eq!(
            m(c3, "/data/lab-a/x/y z").unwrap(),
            Mapped { server_id: 1, rel_root: "/export/lab-a".into(), rel_path: "x/y z".into() }
        );
        assert_eq!(m(c3, "/data/lab-a/").unwrap().rel_path, ".");
        assert_eq!(m(c3, "/data/lab-a/./x").unwrap().rel_path, "x");
        // lab-b is not visible on node 3; /data (public) catches it on the storage 2 export
        assert_eq!(
            m(c3, "/data/lab-b/f").unwrap(),
            Mapped { server_id: 2, rel_root: "/srv/pub".into(), rel_path: "lab-b/f".into() }
        );
        // longest mount point wins on node 4
        assert_eq!(m(c4, "/data/lab-b/f").unwrap().rel_root, "/export/lab-b");
        assert_eq!(m(c4, "/data/only4/q").unwrap().rel_root, "/srv/only4");
        assert_eq!(m(c3, "/data/only4/q").unwrap().rel_root, "/srv/pub");
        assert_eq!(m(c3, "/data-x/f"), Err(MapErr::NotNfsPath));
        // homes: only users allowed on the node
        assert_eq!(
            m(c3, "/home/alice/.ssh").unwrap(),
            Mapped { server_id: 1, rel_root: "/dari-home/alice".into(), rel_path: ".ssh".into() }
        );
        assert_eq!(m(c3, "/home/alice").unwrap().rel_path, ".");
        assert_eq!(m(c3, "/home/bob/x"), Err(MapErr::NotNfsPath));
        assert_eq!(m(c4, "/home/bob/x").unwrap().rel_root, "/dari-home/bob");
        assert_eq!(m(c3, "/home"), Err(MapErr::NotNfsPath));
        assert_eq!(m(c3, "/home/nobody/x"), Err(MapErr::NotNfsPath));
        assert_eq!(m(c3, "/etc/passwd"), Err(MapErr::NotNfsPath));
        assert_eq!(m(c3, "/home/alice/../bob"), Err(MapErr::InvalidPath));
        assert_eq!(m(c3, "relative"), Err(MapErr::InvalidPath));
        assert_eq!(m(c3, "/a//b"), Err(MapErr::InvalidPath));
        let mut t2 = sample();
        t2.home_server = None;
        assert_eq!(t2.map_path(t2.server(3).unwrap(), "/home/alice/x"), Err(MapErr::NotNfsPath));
    }
}
