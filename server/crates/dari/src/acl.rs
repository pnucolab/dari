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

fn peer(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("peername.ip={v4}"),
        IpAddr::V6(v6) => format!("peername.ipv6={v6}"),
    }
}

/// Build the numbered olcAccess values.
pub fn build_acls(base: &str, servers: &[AclServer]) -> anyhow::Result<Vec<String>> {
    if !is_valid_base_dn(base) {
        anyhow::bail!("invalid base DN");
    }
    let mut rules: Vec<String> = vec![
        format!("to * by dn.exact=\"{PEERCRED_ROOT}\" manage by dn.exact=\"{PEERCRED_DARI}\" manage by * break"),
        // Guests: bind only. Their password is owned by the DB (users.password_hash, mirrored here by
        // dari), so no self-write; guest entries are not readable by anyone else (default deny below).
        format!(
            "to dn.subtree=\"ou=guests,{base}\" attrs=userPassword,shadowLastChange,pwdAccountLockedTime by anonymous auth by * none"
        ),
        "to attrs=userPassword,shadowLastChange,pwdAccountLockedTime by self =w by anonymous auth by * none".to_string(),
    ];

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

    #[test]
    fn no_servers() {
        let acls = build_acls(BASE, &[]).unwrap();
        assert_eq!(
            acls,
            vec![
                "{0}to * by dn.exact=\"gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth\" manage by dn.exact=\"gidNumber=10001+uidNumber=10001,cn=peercred,cn=external,cn=auth\" manage by * break",
                "{1}to dn.subtree=\"ou=guests,dc=example,dc=org\" attrs=userPassword,shadowLastChange,pwdAccountLockedTime by anonymous auth by * none",
                "{2}to attrs=userPassword,shadowLastChange,pwdAccountLockedTime by self =w by anonymous auth by * none",
                "{3}to dn.subtree=\"ou=users,dc=example,dc=org\" by self read by * break",
                "{4}to dn.base=\"dc=example,dc=org\" by users search by * none",
                "{5}to * by * none",
            ]
        );
    }

    #[test]
    fn restricted_and_unrestricted() {
        let servers = vec![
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
        ];
        let acls = build_acls(BASE, &servers).unwrap();
        assert_eq!(acls[3], "{3}to dn.subtree=\"ou=users,dc=example,dc=org\" filter=(|(uid=alice)(uid=bob)) by dn.exact=\"cn=node-3,ou=nodes,dc=example,dc=org\" peername.ip=10.0.0.3 read by * break");
        assert_eq!(acls[4], "{4}to dn.subtree=\"ou=groups,dc=example,dc=org\" filter=(|(cn=lab-a)(cn=labadm-lab-a)) by dn.exact=\"cn=node-3,ou=nodes,dc=example,dc=org\" peername.ip=10.0.0.3 read by * break");
        assert_eq!(acls[5], "{5}to dn.subtree=\"ou=users,dc=example,dc=org\" by dn.exact=\"cn=node-1,ou=nodes,dc=example,dc=org\" peername.ip=10.0.0.1 read by dn.exact=\"cn=node-2,ou=nodes,dc=example,dc=org\" peername.ipv6=fd00::2 read by * break");
        assert_eq!(acls[6], "{6}to dn.subtree=\"ou=groups,dc=example,dc=org\" by dn.exact=\"cn=node-1,ou=nodes,dc=example,dc=org\" peername.ip=10.0.0.1 read by dn.exact=\"cn=node-2,ou=nodes,dc=example,dc=org\" peername.ipv6=fd00::2 read by * break");
        // restricted nodes may search the containers (nslcd search bases), nothing more
        let c = "by dn.exact=\"cn=node-3,ou=nodes,dc=example,dc=org\" peername.ip=10.0.0.3 search by dn.exact=\"cn=node-4,ou=nodes,dc=example,dc=org\" peername.ip=10.0.0.4 search by * break";
        assert_eq!(acls[7], format!("{{7}}to dn.base=\"ou=users,dc=example,dc=org\" {c}"));
        assert_eq!(acls[8], format!("{{8}}to dn.base=\"ou=groups,dc=example,dc=org\" {c}"));
        assert_eq!(acls[9], "{9}to dn.subtree=\"ou=users,dc=example,dc=org\" by self read by * break");
        assert_eq!(acls[10], "{10}to dn.base=\"dc=example,dc=org\" by users search by * none");
        assert_eq!(acls[11], "{11}to * by * none");
        assert_eq!(acls.len(), 12);
        // node rules never cover ou=guests
        assert!(!acls.iter().any(|a| a.contains("node-") && a.contains("ou=guests")));
        assert!(!acls.iter().any(|a| a.contains("evil") || a.contains("Bad")));
    }

    #[test]
    fn rejects_bad_base() {
        assert!(build_acls("dc=x) by * write", &[]).is_err());
    }
}
