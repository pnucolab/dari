//! OpenLDAP `olcAccess` rules for `olcDatabase={1}mdb,cn=config` (plan: "LDAP access").
//! Every interpolated value is validated; invalid ones are skipped with a warning.

use std::net::IpAddr;

use crate::validate::{is_valid_base_dn, is_valid_groupname, is_valid_username, labadm_name};

pub const PEERCRED_ROOT: &str = "gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth";
pub const PEERCRED_DARI: &str = "gidNumber=10001+uidNumber=10001,cn=peercred,cn=external,cn=auth";

#[derive(Clone, Debug)]
pub struct AclServer {
    pub id: i64,
    pub ip: IpAddr,
    /// `None` = unrestricted (no allowed groups); otherwise usernames and group names visible to the node.
    pub restricted: Option<(Vec<String>, Vec<String>)>,
}

pub fn node_dn(id: i64, base: &str) -> String {
    format!("cn=node-{id},ou=nodes,{base}")
}

/// Replication account of a site satellite (syncrepl consumer bind DN).
pub fn site_dn(id: i64, base: &str) -> String {
    format!("cn=site-{id},ou=sites,{base}")
}

/// Subtrees a satellite replicates (everything except `ou=guests` and `ou=sites`).
pub const REPLICATED_OUS: [&str; 4] = ["users", "groups", "nodes", "policies"];

/// Which directory the rules are for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclFor {
    /// The central provider: also grants the site replication accounts read access.
    Central,
    /// A satellite replica: only the nodes of that site (identified by their NFS address).
    Replica,
}

fn peer(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("peername.ip={v4}"),
        IpAddr::V6(v6) => format!("peername.ipv6={v6}"),
    }
}

/// Build the numbered olcAccess values of the central directory.
pub fn build_acls(base: &str, servers: &[AclServer]) -> anyhow::Result<Vec<String>> {
    build_acls_for(base, servers, AclFor::Central)
}

/// Build the numbered olcAccess values for the central directory or a satellite replica.
pub fn build_acls_for(base: &str, servers: &[AclServer], target: AclFor) -> anyhow::Result<Vec<String>> {
    if !is_valid_base_dn(base) {
        anyhow::bail!("invalid base DN");
    }
    let mut rules: Vec<String> =
        vec![format!("to * by dn.exact=\"{PEERCRED_ROOT}\" manage by dn.exact=\"{PEERCRED_DARI}\" manage by * break")];
    if target == AclFor::Central {
        // Site satellites (cn=site-<id>,ou=sites) replicate everything nodes and logins need,
        // userPassword included (binds are checked on the replica): high value, the replica's data
        // directory is root-only on the satellite. ou=guests and ou=sites are never replicated.
        let sites = format!("by dn.onelevel=\"ou=sites,{base}\" read by * break");
        rules.push(format!("to dn.base=\"{base}\" {sites}"));
        for ou in REPLICATED_OUS {
            rules.push(format!("to dn.subtree=\"ou={ou},{base}\" {sites}"));
        }
        // replication passwords: bind only
        rules.push(format!("to dn.subtree=\"ou=sites,{base}\" attrs=userPassword by anonymous auth by * none"));
    }
    rules.extend([
        // Guests: bind only. Their password is owned by the DB (users.password_hash, mirrored here by
        // dari), so no self-write; guest entries are not readable by anyone else (default deny below).
        format!(
            "to dn.subtree=\"ou=guests,{base}\" attrs=userPassword,shadowLastChange,pwdAccountLockedTime by anonymous auth by * none"
        ),
        "to attrs=userPassword,shadowLastChange,pwdAccountLockedTime by self =w by anonymous auth by * none".to_string(),
    ]);

    let mut unrestricted: Vec<&AclServer> = Vec::new();
    // restricted nodes search below ou=users / ou=groups (nslcd bases): they need `search` on the
    // container entries themselves, which their filtered rules do not cover (else noSuchObject)
    let mut containers: Vec<String> = Vec::new();
    for srv in servers {
        let Some((users, groups)) = &srv.restricted else {
            unrestricted.push(srv);
            continue;
        };
        containers.push(format!("by dn.exact=\"{}\" {} search", node_dn(srv.id, base), peer(&srv.ip)));
        let who = format!("by dn.exact=\"{}\" {} read by * break", node_dn(srv.id, base), peer(&srv.ip));

        let mut users: Vec<&String> = users
            .iter()
            .filter(|u| {
                let ok = is_valid_username(u);
                if !ok {
                    tracing::warn!("ACL: skipping invalid user name {u:?}");
                }
                ok
            })
            .collect();
        users.sort();
        users.dedup();
        if !users.is_empty() {
            let filter: String = users.iter().map(|u| format!("(uid={})", ldap3::ldap_escape(u.as_str()))).collect();
            rules.push(format!("to dn.subtree=\"ou=users,{base}\" filter=(|{filter}) {who}"));
        }

        let mut groups: Vec<&String> = groups
            .iter()
            .filter(|g| {
                let ok = is_valid_groupname(g);
                if !ok {
                    tracing::warn!("ACL: skipping invalid group name {g:?}");
                }
                ok
            })
            .collect();
        groups.sort();
        groups.dedup();
        if !groups.is_empty() {
            // a node that sees lab `<g>` also sees its admin group `labadm-<g>` (sudo, ACL entries)
            let filter: String = groups
                .iter()
                .map(|g| {
                    let mut f = format!("(cn={})", ldap3::ldap_escape(g.as_str()));
                    if let Some(adm) = labadm_name(g) {
                        f.push_str(&format!("(cn={})", ldap3::ldap_escape(adm.as_str())));
                    }
                    f
                })
                .collect();
            rules.push(format!("to dn.subtree=\"ou=groups,{base}\" filter=(|{filter}) {who}"));
        }
    }

    if !unrestricted.is_empty() {
        let by: Vec<String> = unrestricted
            .iter()
            .map(|s| format!("by dn.exact=\"{}\" {} read", node_dn(s.id, base), peer(&s.ip)))
            .collect();
        let by = by.join(" ");
        rules.push(format!("to dn.subtree=\"ou=users,{base}\" {by} by * break"));
        rules.push(format!("to dn.subtree=\"ou=groups,{base}\" {by} by * break"));
    }
    if !containers.is_empty() {
        let by = containers.join(" ");
        rules.push(format!("to dn.base=\"ou=users,{base}\" {by} by * break"));
        rules.push(format!("to dn.base=\"ou=groups,{base}\" {by} by * break"));
    }

    // users read their own entry: nslcd's PAM module (ssh/sudo on nodes) binds as the user and then
    // reads the user's DN with that bind, failing with noSuchObject without this
    rules.push(format!("to dn.subtree=\"ou=users,{base}\" by self read by * break"));
    rules.push(format!("to dn.base=\"{base}\" by users search by * none"));
    rules.push("to * by * none".to_string());

    Ok(rules.into_iter().enumerate().map(|(i, r)| format!("{{{i}}}{r}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "dc=example,dc=org";
    const PEER: &str = "{0}to * by dn.exact=\"gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth\" manage by dn.exact=\"gidNumber=10001+uidNumber=10001,cn=peercred,cn=external,cn=auth\" manage by * break";

    #[test]
    fn no_servers() {
        let acls = build_acls(BASE, &[]).unwrap();
        assert_eq!(
            acls,
            vec![
                PEER,
                "{1}to dn.base=\"dc=example,dc=org\" by dn.onelevel=\"ou=sites,dc=example,dc=org\" read by * break",
                "{2}to dn.subtree=\"ou=users,dc=example,dc=org\" by dn.onelevel=\"ou=sites,dc=example,dc=org\" read by * break",
                "{3}to dn.subtree=\"ou=groups,dc=example,dc=org\" by dn.onelevel=\"ou=sites,dc=example,dc=org\" read by * break",
                "{4}to dn.subtree=\"ou=nodes,dc=example,dc=org\" by dn.onelevel=\"ou=sites,dc=example,dc=org\" read by * break",
                "{5}to dn.subtree=\"ou=policies,dc=example,dc=org\" by dn.onelevel=\"ou=sites,dc=example,dc=org\" read by * break",
                "{6}to dn.subtree=\"ou=sites,dc=example,dc=org\" attrs=userPassword by anonymous auth by * none",
                "{7}to dn.subtree=\"ou=guests,dc=example,dc=org\" attrs=userPassword,shadowLastChange,pwdAccountLockedTime by anonymous auth by * none",
                "{8}to attrs=userPassword,shadowLastChange,pwdAccountLockedTime by self =w by anonymous auth by * none",
                "{9}to dn.subtree=\"ou=users,dc=example,dc=org\" by self read by * break",
                "{10}to dn.base=\"dc=example,dc=org\" by users search by * none",
                "{11}to * by * none",
            ]
        );
        // sites never get anything below ou=guests / ou=sites except binding
        assert!(!acls.iter().any(|a| a.contains("ou=guests") && a.contains("dn.onelevel")));
    }

    fn servers() -> Vec<AclServer> {
        vec![
            AclServer {
                id: 3,
                ip: "10.0.0.3".parse().unwrap(),
                restricted: Some((
                    vec!["bob".into(), "alice".into(), "bob".into(), "evil)(uid=*".into()],
                    vec!["lab-a".into(), "Bad*".into()],
                )),
            },
            AclServer { id: 1, ip: "10.0.0.1".parse().unwrap(), restricted: None },
            AclServer { id: 2, ip: "fd00::2".parse().unwrap(), restricted: None },
            AclServer { id: 4, ip: "10.0.0.4".parse().unwrap(), restricted: Some((vec![], vec![])) },
        ]
    }

    /// The node part (after the fixed head) is identical for central and replica.
    fn node_rules(acls: &[String], head: usize) -> Vec<String> {
        acls[head..].iter().map(|a| a.split_once('}').unwrap().1.to_string()).collect()
    }

    #[test]
    fn restricted_and_unrestricted() {
        let acls = build_acls(BASE, &servers()).unwrap();
        let r = node_rules(&acls, 9);
        assert_eq!(r[0], "to dn.subtree=\"ou=users,dc=example,dc=org\" filter=(|(uid=alice)(uid=bob)) by dn.exact=\"cn=node-3,ou=nodes,dc=example,dc=org\" peername.ip=10.0.0.3 read by * break");
        assert_eq!(r[1], "to dn.subtree=\"ou=groups,dc=example,dc=org\" filter=(|(cn=lab-a)(cn=labadm-lab-a)) by dn.exact=\"cn=node-3,ou=nodes,dc=example,dc=org\" peername.ip=10.0.0.3 read by * break");
        assert_eq!(r[2], "to dn.subtree=\"ou=users,dc=example,dc=org\" by dn.exact=\"cn=node-1,ou=nodes,dc=example,dc=org\" peername.ip=10.0.0.1 read by dn.exact=\"cn=node-2,ou=nodes,dc=example,dc=org\" peername.ipv6=fd00::2 read by * break");
        assert_eq!(r[3], "to dn.subtree=\"ou=groups,dc=example,dc=org\" by dn.exact=\"cn=node-1,ou=nodes,dc=example,dc=org\" peername.ip=10.0.0.1 read by dn.exact=\"cn=node-2,ou=nodes,dc=example,dc=org\" peername.ipv6=fd00::2 read by * break");
        // restricted nodes may search the containers (nslcd search bases), nothing more
        let c = "by dn.exact=\"cn=node-3,ou=nodes,dc=example,dc=org\" peername.ip=10.0.0.3 search by dn.exact=\"cn=node-4,ou=nodes,dc=example,dc=org\" peername.ip=10.0.0.4 search by * break";
        assert_eq!(r[4], format!("to dn.base=\"ou=users,dc=example,dc=org\" {c}"));
        assert_eq!(r[5], format!("to dn.base=\"ou=groups,dc=example,dc=org\" {c}"));
        assert_eq!(r[6], "to dn.subtree=\"ou=users,dc=example,dc=org\" by self read by * break");
        assert_eq!(r[7], "to dn.base=\"dc=example,dc=org\" by users search by * none");
        assert_eq!(r[8], "to * by * none");
        assert_eq!(acls.len(), 18);
        assert_eq!(acls[17], "{17}to * by * none");
        // node rules never cover ou=guests
        assert!(!acls.iter().any(|a| a.contains("node-") && a.contains("ou=guests")));
        assert!(!acls.iter().any(|a| a.contains("evil") || a.contains("Bad")));
    }

    #[test]
    fn replica_rules() {
        let central = build_acls(BASE, &servers()).unwrap();
        let replica = build_acls_for(BASE, &servers(), AclFor::Replica).unwrap();
        assert_eq!(replica[0], PEER);
        assert!(replica[1].starts_with("{1}to dn.subtree=\"ou=guests,"));
        assert!(!replica.iter().any(|a| a.contains("ou=sites")), "no site rules on a replica");
        assert_eq!(node_rules(&replica, 3), node_rules(&central, 9));
        assert_eq!(replica.len(), central.len() - 6);
        for (i, r) in replica.iter().enumerate() {
            assert!(r.starts_with(&format!("{{{i}}}")));
        }
        assert_eq!(site_dn(7, BASE), "cn=site-7,ou=sites,dc=example,dc=org");
    }

    #[test]
    fn rejects_bad_base() {
        assert!(build_acls("dc=x) by * write", &[]).is_err());
        assert!(build_acls_for("dc=x) by * write", &[], AclFor::Replica).is_err());
    }
}
