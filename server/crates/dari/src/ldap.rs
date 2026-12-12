//! LDAP operations over ldapi with SASL EXTERNAL (peer credentials); no admin password.
//! User password checks are a synchronous simple bind as the user.

use std::collections::HashSet;
use std::time::Duration;

use ldap3::{LdapConnAsync, LdapConnSettings, Mod, Scope, SearchEntry};

use crate::validate::{is_valid_base_dn, is_valid_groupname, is_valid_shell, is_valid_username};

const TIMEOUT: Duration = Duration::from_secs(10);

pub const LOCKED_TIME: &str = "000001010000Z";

const RC_SUCCESS: u32 = 0;
const RC_NO_SUCH_ATTRIBUTE: u32 = 16;
const RC_NO_SUCH_OBJECT: u32 = 32;
const RC_INVALID_CREDENTIALS: u32 = 49;
const RC_ALREADY_EXISTS: u32 = 68;

#[derive(Debug, thiserror::Error)]
pub enum LdapErr {
    #[error("ldap: {0}")]
    Ldap(#[from] ldap3::LdapError),
    #[error("ldap operation {op} failed with rc={rc}: {text}")]
    Rc { op: &'static str, rc: u32, text: String },
    #[error("refusing invalid value for {0}")]
    Invalid(&'static str),
}

pub type LResult<T> = Result<T, LdapErr>;

fn check(op: &'static str, res: ldap3::LdapResult, ok: &[u32]) -> LResult<u32> {
    if res.rc == RC_SUCCESS || ok.contains(&res.rc) {
        Ok(res.rc)
    } else {
        Err(LdapErr::Rc { op, rc: res.rc, text: res.text })
    }
}

/// Attributes of a POSIX account entry.
#[derive(Clone, Debug)]
pub struct LdapUser {
    pub username: String,
    pub uid: i32,
    pub gid: i32,
    pub shell: String,
}

impl LdapUser {
    fn validate(&self) -> LResult<()> {
        if !is_valid_username(&self.username) {
            return Err(LdapErr::Invalid("username"));
        }
        if self.uid <= 0 || self.gid <= 0 {
            return Err(LdapErr::Invalid("uid/gid"));
        }
        if !is_valid_shell(&self.shell) {
            return Err(LdapErr::Invalid("shell"));
        }
        Ok(())
    }

    fn attrs(&self) -> Vec<(&'static str, Vec<String>)> {
        vec![
            ("uid", vec![self.username.clone()]),
            ("sn", vec![self.username.clone()]),
            ("uidNumber", vec![self.uid.to_string()]),
            ("gidNumber", vec![self.gid.to_string()]),
            ("loginShell", vec![self.shell.clone()]),
            ("homeDirectory", vec![format!("/home/{}", self.username)]),
        ]
    }
}

fn set(values: Vec<String>) -> HashSet<String> {
    values.into_iter().collect()
}

#[derive(Clone)]
pub struct Ldap {
    uri: String,
    base: String,
}

impl Ldap {
    pub fn new(uri: &str, base: &str) -> Self {
        Ldap { uri: uri.to_string(), base: base.to_string() }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn user_dn(&self, username: &str) -> LResult<String> {
        if !is_valid_username(username) {
            return Err(LdapErr::Invalid("username"));
        }
        Ok(format!("cn={},ou=users,{}", ldap3::dn_escape(username), self.base))
    }

    pub fn group_dn(&self, name: &str) -> LResult<String> {
        if !is_valid_groupname(name) {
            return Err(LdapErr::Invalid("group name"));
        }
        Ok(format!("cn={},ou=groups,{}", ldap3::dn_escape(name), self.base))
    }

    pub fn node_dn(&self, id: i64) -> String {
        crate::acl::node_dn(id, &self.base)
    }

    async fn connect(&self) -> LResult<ldap3::Ldap> {
        let settings = LdapConnSettings::new().set_conn_timeout(TIMEOUT);
        let (conn, ldap) = LdapConnAsync::with_settings(settings, &self.uri).await?;
        ldap3::drive!(conn);
        Ok(ldap)
    }

    /// Connection bound with SASL EXTERNAL (manage rights via peercred ACL).
    async fn admin(&self) -> LResult<ldap3::Ldap> {
        if !is_valid_base_dn(&self.base) {
            return Err(LdapErr::Invalid("base dn"));
        }
        let mut ldap = self.connect().await?;
        let res = ldap.with_timeout(TIMEOUT).sasl_external_bind().await?;
        check("sasl external bind", res, &[])?;
        Ok(ldap)
    }

    /// Simple bind as the user (honours ppolicy locks). Empty passwords are rejected up front
    /// (an empty simple bind would be an anonymous bind and "succeed").
    pub async fn check_password(&self, username: &str, password: &str) -> LResult<bool> {
        if password.is_empty() || password.len() > 1024 {
            return Ok(false);
        }
        let dn = self.user_dn(username)?;
        let mut ldap = self.connect().await?;
        let res = ldap.with_timeout(TIMEOUT).simple_bind(&dn, password).await?;
        let _ = ldap.unbind().await;
        match res.rc {
            RC_SUCCESS => Ok(true),
            RC_INVALID_CREDENTIALS => Ok(false),
            rc => Err(LdapErr::Rc { op: "user bind", rc, text: res.text }),
        }
    }

    async fn exists(ldap: &mut ldap3::Ldap, dn: &str) -> LResult<bool> {
        let res = ldap
            .with_timeout(TIMEOUT)
            .search(dn, Scope::Base, "(objectClass=*)", vec!["1.1"])
            .await?;
        let (entries, result) = (res.0, res.1);
        if result.rc == RC_NO_SUCH_OBJECT {
            return Ok(false);
        }
        check("search", result, &[])?;
        Ok(!entries.is_empty())
    }

    async fn ensure_entry(ldap: &mut ldap3::Ldap, dn: &str, attrs: Vec<(&str, HashSet<&str>)>) -> LResult<()> {
        if Self::exists(ldap, dn).await? {
            return Ok(());
        }
        tracing::info!("creating LDAP entry {dn}");
        let res = ldap.with_timeout(TIMEOUT).add(dn, attrs).await?;
        check("add", res, &[RC_ALREADY_EXISTS])?;
        Ok(())
    }

    /// Make sure the OUs and the default password policy exist.
    pub async fn ensure_base(&self) -> LResult<()> {
        let mut ldap = self.admin().await?;
        for ou in ["users", "groups", "nodes", "policies"] {
            let dn = format!("ou={ou},{}", self.base);
            Self::ensure_entry(
                &mut ldap,
                &dn,
                vec![("objectClass", HashSet::from(["organizationalUnit", "top"])), ("ou", HashSet::from([ou]))],
            )
            .await?;
        }
        let policy = format!("cn=default,ou=policies,{}", self.base);
        if let Err(e) = Self::ensure_entry(
            &mut ldap,
            &policy,
            vec![
                ("objectClass", HashSet::from(["top", "device", "pwdPolicy"])),
                ("cn", HashSet::from(["default"])),
                ("pwdAttribute", HashSet::from(["userPassword"])),
                ("pwdMaxFailure", HashSet::from(["10"])),
                ("pwdLockout", HashSet::from(["TRUE"])),
                ("pwdLockoutDuration", HashSet::from(["900"])),
                ("pwdFailureCountInterval", HashSet::from(["900"])),
            ],
        )
        .await
        {
            tracing::warn!("cannot create default password policy (ppolicy schema loaded?): {e}");
        }
        let _ = ldap.unbind().await;
        Ok(())
    }

    /// Create the user entry, or fix its attributes if it exists. `password_hash` (`{ARGON2}...`)
    /// is only written when the entry is created. `locked` adds the permanent ppolicy lock on create.
    pub async fn upsert_user(&self, user: &LdapUser, password_hash: Option<&str>, locked: bool) -> LResult<bool> {
        user.validate()?;
        let dn = self.user_dn(&user.username)?;
        let mut ldap = self.admin().await?;
        let created = if Self::exists(&mut ldap, &dn).await? {
            let mods: Vec<Mod<String>> =
                user.attrs().into_iter().map(|(k, v)| Mod::Replace(k.to_string(), set(v))).collect();
            let res = ldap.with_timeout(TIMEOUT).modify(&dn, mods).await?;
            check("modify user", res, &[])?;
            false
        } else {
            let mut attrs: Vec<(String, HashSet<String>)> = vec![
                (
                    "objectClass".into(),
                    set(vec!["posixAccount".into(), "inetOrgPerson".into(), "top".into()]),
                ),
                ("cn".into(), set(vec![user.username.clone()])),
            ];
            attrs.extend(user.attrs().into_iter().map(|(k, v)| (k.to_string(), set(v))));
            if let Some(h) = password_hash {
                attrs.push(("userPassword".into(), set(vec![h.to_string()])));
            }
            if locked {
                attrs.push(("pwdAccountLockedTime".into(), set(vec![LOCKED_TIME.into()])));
            }
            let res = ldap.with_timeout(TIMEOUT).add(&dn, attrs).await?;
            check("add user", res, &[])?;
            true
        };
        let _ = ldap.unbind().await;
        Ok(created)
    }

    /// modrdn `cn=old` -> `cn=new` (keeps the password), then fix uid/sn/homeDirectory.
    pub async fn rename_user(&self, old: &str, user: &LdapUser) -> LResult<()> {
        user.validate()?;
        let old_dn = self.user_dn(old)?;
        let new_rdn = format!("cn={}", ldap3::dn_escape(user.username.as_str()));
        let mut ldap = self.admin().await?;
        if Self::exists(&mut ldap, &old_dn).await? {
            let res = ldap.with_timeout(TIMEOUT).modifydn(&old_dn, &new_rdn, true, None).await?;
            check("modrdn user", res, &[])?;
        }
        let _ = ldap.unbind().await;
        self.upsert_user(user, None, false).await.map(|_| ())
    }

    pub async fn delete_entry(&self, dn: &str) -> LResult<()> {
        let mut ldap = self.admin().await?;
        let res = ldap.with_timeout(TIMEOUT).delete(dn).await?;
        let _ = ldap.unbind().await;
        check("delete", res, &[RC_NO_SUCH_OBJECT])?;
        Ok(())
    }

    pub async fn delete_user(&self, username: &str) -> LResult<()> {
        let dn = self.user_dn(username)?;
        self.delete_entry(&dn).await
    }

    async fn modify(&self, dn: &str, mods: Vec<Mod<String>>, ok: &[u32]) -> LResult<u32> {
        let mut ldap = self.admin().await?;
        let res = ldap.with_timeout(TIMEOUT).modify(dn, mods).await?;
        let _ = ldap.unbind().await;
        check("modify", res, ok)
    }

    /// Replace userPassword with an already computed `{ARGON2}` hash.
    pub async fn set_password_hash(&self, username: &str, hash: &str) -> LResult<()> {
        let dn = self.user_dn(username)?;
        self.modify(&dn, vec![Mod::Replace("userPassword".into(), set(vec![hash.to_string()]))], &[])
            .await
            .map(|_| ())
    }

    /// Current userPassword value (read with manage rights), for local verification of locked accounts.
    pub async fn get_password_hash(&self, username: &str) -> LResult<Option<String>> {
        let dn = self.user_dn(username)?;
        let mut ldap = self.admin().await?;
        let res = ldap
            .with_timeout(TIMEOUT)
            .search(&dn, Scope::Base, "(objectClass=*)", vec!["userPassword"])
            .await?;
        let _ = ldap.unbind().await;
        if res.1.rc == RC_NO_SUCH_OBJECT {
            return Ok(None);
        }
        let (entries, _) = res.success()?;
        let Some(entry) = entries.into_iter().next() else { return Ok(None) };
        let entry = SearchEntry::construct(entry);
        let value = entry
            .attrs
            .get("userPassword")
            .and_then(|v| v.first().cloned())
            .or_else(|| {
                entry
                    .bin_attrs
                    .get("userPassword")
                    .and_then(|v| v.first())
                    .and_then(|b| String::from_utf8(b.clone()).ok())
            });
        Ok(value)
    }

    /// Permanent ppolicy lock (deactivation): blocks SSH / VPN / portal binds.
    pub async fn lock(&self, username: &str) -> LResult<()> {
        let dn = self.user_dn(username)?;
        let rc = self
            .modify(
                &dn,
                vec![Mod::Replace("pwdAccountLockedTime".into(), set(vec![LOCKED_TIME.into()]))],
                &[RC_NO_SUCH_OBJECT],
            )
            .await?;
        if rc == RC_NO_SUCH_OBJECT {
            tracing::warn!("lock: no LDAP entry for {username}");
        }
        Ok(())
    }

    pub async fn unlock(&self, username: &str) -> LResult<()> {
        let dn = self.user_dn(username)?;
        self.modify(
            &dn,
            vec![Mod::Delete("pwdAccountLockedTime".into(), HashSet::new())],
            &[RC_NO_SUCH_ATTRIBUTE, RC_NO_SUCH_OBJECT],
        )
        .await
        .map(|_| ())
    }

    /// Create or replace a posixGroup (no secrets in groups, so replace attributes freely).
    pub async fn upsert_group(&self, name: &str, gid: i32, members: &[String]) -> LResult<()> {
        let dn = self.group_dn(name)?;
        if gid <= 0 {
            return Err(LdapErr::Invalid("gid"));
        }
        let members: Vec<String> = members.iter().filter(|m| is_valid_username(m)).cloned().collect();
        let mut ldap = self.admin().await?;
        if Self::exists(&mut ldap, &dn).await? {
            let mods = vec![
                Mod::Replace("gidNumber".to_string(), set(vec![gid.to_string()])),
                Mod::Replace("memberUid".to_string(), set(members)),
            ];
            let res = ldap.with_timeout(TIMEOUT).modify(&dn, mods).await?;
            check("modify group", res, &[])?;
        } else {
            let mut attrs: Vec<(String, HashSet<String>)> = vec![
                ("objectClass".into(), set(vec!["posixGroup".into(), "top".into()])),
                ("cn".into(), set(vec![name.to_string()])),
                ("gidNumber".into(), set(vec![gid.to_string()])),
            ];
            if !members.is_empty() {
                attrs.push(("memberUid".into(), set(members)));
            }
            let res = ldap.with_timeout(TIMEOUT).add(&dn, attrs).await?;
            check("add group", res, &[])?;
        }
        let _ = ldap.unbind().await;
        Ok(())
    }

    pub async fn rename_group(&self, old: &str, new: &str) -> LResult<()> {
        let old_dn = self.group_dn(old)?;
        self.group_dn(new)?;
        let mut ldap = self.admin().await?;
        if Self::exists(&mut ldap, &old_dn).await? {
            let rdn = format!("cn={}", ldap3::dn_escape(new));
            let res = ldap.with_timeout(TIMEOUT).modifydn(&old_dn, &rdn, true, None).await?;
            check("modrdn group", res, &[])?;
        }
        let _ = ldap.unbind().await;
        Ok(())
    }

    pub async fn delete_group(&self, name: &str) -> LResult<()> {
        let dn = self.group_dn(name)?;
        self.delete_entry(&dn).await
    }

    /// Create or update the node service account with a new `{ARGON2}` password.
    pub async fn set_node_password(&self, id: i64, hash: &str) -> LResult<String> {
        let dn = self.node_dn(id);
        let cn = format!("node-{id}");
        let mut ldap = self.admin().await?;
        if Self::exists(&mut ldap, &dn).await? {
            let res = ldap
                .with_timeout(TIMEOUT)
                .modify(&dn, vec![Mod::Replace("userPassword".to_string(), set(vec![hash.to_string()]))])
                .await?;
            check("modify node", res, &[])?;
        } else {
            let attrs: Vec<(String, HashSet<String>)> = vec![
                (
                    "objectClass".into(),
                    set(vec!["applicationProcess".into(), "simpleSecurityObject".into(), "top".into()]),
                ),
                ("cn".into(), set(vec![cn])),
                ("userPassword".into(), set(vec![hash.to_string()])),
            ];
            let res = ldap.with_timeout(TIMEOUT).add(&dn, attrs).await?;
            check("add node", res, &[])?;
        }
        let _ = ldap.unbind().await;
        Ok(dn)
    }

    pub async fn delete_node(&self, id: i64) -> LResult<()> {
        let dn = self.node_dn(id);
        self.delete_entry(&dn).await
    }

    /// `cn` values of the direct children of `ou=<ou>,<base>`.
    pub async fn list_cns(&self, ou: &str) -> LResult<Vec<String>> {
        let base = format!("ou={ou},{}", self.base);
        let mut ldap = self.admin().await?;
        let res = ldap
            .with_timeout(TIMEOUT)
            .search(&base, Scope::OneLevel, "(objectClass=*)", vec!["cn"])
            .await?;
        let _ = ldap.unbind().await;
        if res.1.rc == RC_NO_SUCH_OBJECT {
            return Ok(vec![]);
        }
        let (entries, _) = res.success()?;
        Ok(entries
            .into_iter()
            .filter_map(|e| {
                let e = SearchEntry::construct(e);
                // derive from the DN's RDN to be independent of multi-valued cn
                let rdn = e.dn.split(',').next()?.to_string();
                rdn.strip_prefix("cn=").map(str::to_string)
            })
            .collect())
    }

    /// Replace olcAccess of the main database.
    pub async fn apply_acls(&self, rules: Vec<String>) -> LResult<()> {
        // olcAccess is X-ORDERED; ldap3 takes a HashSet per modification, so send one value per
        // modification (replace with the first, then add the rest in order) in a single atomic modify.
        let mut mods: Vec<Mod<String>> = Vec::with_capacity(rules.len());
        for (i, rule) in rules.into_iter().enumerate() {
            if i == 0 {
                mods.push(Mod::Replace("olcAccess".to_string(), set(vec![rule])));
            } else {
                mods.push(Mod::Add("olcAccess".to_string(), set(vec![rule])));
            }
        }
        let mut ldap = self.admin().await?;
        let res = ldap.with_timeout(TIMEOUT).modify("olcDatabase={1}mdb,cn=config", mods).await?;
        let _ = ldap.unbind().await;
        check("modify olcAccess", res, &[])?;
        Ok(())
    }
}
