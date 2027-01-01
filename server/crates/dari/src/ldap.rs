//! LDAP operations over ldapi with SASL EXTERNAL (peer credentials); no admin password.
//! User password checks are a synchronous simple bind as the user.

use std::collections::HashSet;
use std::time::Duration;

use ldap3::{LdapConnAsync, LdapConnSettings, Mod, Scope, SearchEntry};

use crate::validate::{
    is_guest_username, is_valid_base_dn, is_valid_email, is_valid_groupname, is_valid_labadm_name, is_valid_shell, is_valid_username,
};

const TIMEOUT: Duration = Duration::from_secs(10);

/// The main (mdb) database in cn=config, on the central directory and on replicas.
pub const MDB_CONFIG_DN: &str = "olcDatabase={1}mdb,cn=config";

pub const LOCKED_TIME: &str = "000001010000Z";
/// `shadowExpire` of a deactivated account (days since 1970: expired long ago)
const EXPIRED_DAY: &str = "1";

const RC_SUCCESS: u32 = 0;
const RC_NO_SUCH_ATTRIBUTE: u32 = 16;
const RC_TYPE_OR_VALUE_EXISTS: u32 = 20;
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
    /// where the homes are mounted (`homeDirectory` = `<home_base>/<username>`)
    pub home_base: String,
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
            ("homeDirectory", vec![format!("{}/{}", self.home_base.trim_end_matches('/'), self.username)]),
        ]
    }
}

fn set(values: Vec<String>) -> HashSet<String> {
    values.into_iter().collect()
}

/// A guest account (`users.kind = 'guest'`) in `ou=guests`: `inetOrgPerson` only (no posixAccount),
/// so compute nodes never see it. Its `userPassword` mirrors `users.password_hash` (`{ARGON2}` + PHC).
#[derive(Clone, Debug)]
pub struct LdapGuest {
    pub username: String,
    pub email: String,
}

impl LdapGuest {
    fn mail(&self) -> Option<String> {
        let e = self.email.trim();
        is_valid_email(e).then(|| e.to_string())
    }
}

/// What [`Ldap::sync_guest`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestSync {
    Created,
    Updated,
    Unchanged,
    /// The entry is missing and there is no argon2 hash to create it with.
    Skipped,
}

/// LDAP `userPassword` for a guest's DB hash: only argon2id PHC strings can be mirrored
/// (slapd's argon2 module verifies them); legacy Django pbkdf2 hashes cannot.
pub fn guest_ldap_hash(db_hash: &str) -> Option<String> {
    db_hash.starts_with("$argon2id$").then(|| format!("{{ARGON2}}{db_hash}"))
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

    /// `cn=<guestN>,ou=guests,<base>`; only `guest<N>` names are accepted.
    pub fn guest_dn(&self, username: &str) -> LResult<String> {
        if !is_valid_username(username) || !is_guest_username(username) {
            return Err(LdapErr::Invalid("guest name"));
        }
        Ok(format!("cn={},ou=guests,{}", ldap3::dn_escape(username), self.base))
    }

    /// Regular groups and `labadm-<lab>` groups.
    pub fn group_dn(&self, name: &str) -> LResult<String> {
        if !is_valid_groupname(name) && !is_valid_labadm_name(name) {
            return Err(LdapErr::Invalid("group name"));
        }
        Ok(format!("cn={},ou=groups,{}", ldap3::dn_escape(name), self.base))
    }

    pub fn node_dn(&self, id: i64) -> String {
        crate::acl::node_dn(id, &self.base)
    }

    pub fn site_dn(&self, id: i64) -> String {
        crate::acl::site_dn(id, &self.base)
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
        for ou in ["users", "guests", "groups", "nodes", "policies", "sites"] {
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
                attrs[0].1.insert("shadowAccount".into());
                attrs.push(("shadowExpire".into(), set(vec![EXPIRED_DAY.into()])));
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
    /// Deactivate: the password policy lock stops password logins, `shadowExpire` makes nslcd
    /// refuse the account in the PAM account phase too (logins without a password: ssh keys).
    pub async fn lock(&self, username: &str) -> LResult<()> {
        let dn = self.user_dn(username)?;
        self.lock_dn(&dn).await?;
        self.set_expired(&dn, true).await
    }

    pub async fn unlock(&self, username: &str) -> LResult<()> {
        let dn = self.user_dn(username)?;
        self.unlock_dn(&dn).await?;
        self.set_expired(&dn, false).await
    }

    async fn set_expired(&self, dn: &str, expired: bool) -> LResult<()> {
        if expired {
            self.modify(dn, vec![Mod::Add("objectClass".into(), set(vec!["shadowAccount".into()]))], &[RC_TYPE_OR_VALUE_EXISTS, RC_NO_SUCH_OBJECT])
                .await?;
            self.modify(dn, vec![Mod::Replace("shadowExpire".into(), set(vec![EXPIRED_DAY.into()]))], &[RC_NO_SUCH_OBJECT]).await?;
        } else {
            self.modify(dn, vec![Mod::Delete("shadowExpire".into(), HashSet::new())], &[RC_NO_SUCH_ATTRIBUTE, RC_NO_SUCH_OBJECT])
                .await?;
        }
        Ok(())
    }

    /// Bring `shadowExpire` in line with the lock of every account in ou=users (locked accounts
    /// created or locked by an older version, or changed by hand). Returns (expired, cleared).
    pub async fn sync_expiry(&self) -> LResult<(usize, usize)> {
        let base = format!("ou=users,{}", self.base);
        let mut found = Vec::new();
        for filter in [
            "(&(objectClass=posixAccount)(pwdAccountLockedTime=*)(!(shadowExpire=*)))",
            "(&(objectClass=posixAccount)(shadowExpire=*)(!(pwdAccountLockedTime=*)))",
        ] {
            let mut ldap = self.admin().await?;
            let res = ldap.with_timeout(TIMEOUT).search(&base, Scope::OneLevel, filter, vec!["1.1"]).await?;
            let _ = ldap.unbind().await;
            if res.1.rc == RC_NO_SUCH_OBJECT {
                found.push(vec![]);
                continue;
            }
            let (entries, _) = res.success()?;
            found.push(entries.into_iter().map(|e| SearchEntry::construct(e).dn).collect::<Vec<_>>());
        }
        for dn in &found[0] {
            self.set_expired(dn, true).await?;
        }
        for dn in &found[1] {
            self.set_expired(dn, false).await?;
        }
        Ok((found[0].len(), found[1].len()))
    }

    async fn lock_dn(&self, dn: &str) -> LResult<()> {
        let rc = self
            .modify(
                dn,
                vec![Mod::Replace("pwdAccountLockedTime".into(), set(vec![LOCKED_TIME.into()]))],
                &[RC_NO_SUCH_OBJECT],
            )
            .await?;
        if rc == RC_NO_SUCH_OBJECT {
            tracing::warn!("lock: no LDAP entry {dn}");
        }
        Ok(())
    }

    async fn unlock_dn(&self, dn: &str) -> LResult<()> {
        self.modify(
            dn,
            vec![Mod::Delete("pwdAccountLockedTime".into(), HashSet::new())],
            &[RC_NO_SUCH_ATTRIBUTE, RC_NO_SUCH_OBJECT],
        )
        .await
        .map(|_| ())
    }

    pub async fn delete_guest(&self, username: &str) -> LResult<()> {
        let dn = self.guest_dn(username)?;
        self.delete_entry(&dn).await
    }

    /// Create or update a guest entry. `password_hash` is the `{ARGON2}` value (see [`guest_ldap_hash`]);
    /// it replaces `userPassword` only when it differs (an unchanged password keeps ppolicy's failure
    /// state). A missing entry is only created when a hash is given. `lock`: `Some(true)` = permanent
    /// lock, `Some(false)` = remove any lock, `None` = leave as is (but a new entry is created unlocked).
    pub async fn sync_guest(&self, guest: &LdapGuest, password_hash: Option<&str>, lock: Option<bool>) -> LResult<GuestSync> {
        let dn = self.guest_dn(&guest.username)?;
        if let Some(h) = password_hash
            && !h.starts_with("{ARGON2}$argon2id$")
        {
            return Err(LdapErr::Invalid("guest password hash"));
        }
        let mail = guest.mail();
        let mut ldap = self.admin().await?;
        let res = ldap
            .with_timeout(TIMEOUT)
            .search(&dn, Scope::Base, "(objectClass=*)", vec!["mail", "userPassword", "pwdAccountLockedTime"])
            .await?;
        let current = if res.1.rc == RC_NO_SUCH_OBJECT {
            None
        } else {
            let (entries, _) = res.success()?;
            entries.into_iter().next().map(SearchEntry::construct)
        };
        let outcome = match current {
            None => {
                let Some(h) = password_hash else {
                    let _ = ldap.unbind().await;
                    return Ok(GuestSync::Skipped);
                };
                let mut attrs: Vec<(String, HashSet<String>)> = vec![
                    ("objectClass".into(), set(vec!["inetOrgPerson".into(), "top".into()])),
                    ("cn".into(), set(vec![guest.username.clone()])),
                    ("sn".into(), set(vec![guest.username.clone()])),
                    ("uid".into(), set(vec![guest.username.clone()])),
                    ("userPassword".into(), set(vec![h.to_string()])),
                ];
                if let Some(m) = &mail {
                    attrs.push(("mail".into(), set(vec![m.clone()])));
                }
                if lock == Some(true) {
                    attrs.push(("pwdAccountLockedTime".into(), set(vec![LOCKED_TIME.into()])));
                }
                let res = ldap.with_timeout(TIMEOUT).add(&dn, attrs).await?;
                check("add guest", res, &[])?;
                tracing::info!("created LDAP guest entry {dn}");
                GuestSync::Created
            }
            Some(entry) => {
                let first = |k: &str| -> Option<String> {
                    entry.attrs.get(k).and_then(|v| v.first().cloned()).or_else(|| {
                        entry.bin_attrs.get(k).and_then(|v| v.first()).and_then(|b| String::from_utf8(b.clone()).ok())
                    })
                };
                let mut mods: Vec<Mod<String>> = Vec::new();
                if first("mail") != mail {
                    mods.push(match &mail {
                        Some(m) => Mod::Replace("mail".into(), set(vec![m.clone()])),
                        None => Mod::Delete("mail".into(), HashSet::new()),
                    });
                }
                if let Some(h) = password_hash
                    && first("userPassword").as_deref() != Some(h)
                {
                    mods.push(Mod::Replace("userPassword".into(), set(vec![h.to_string()])));
                }
                let changed = !mods.is_empty();
                if changed {
                    let res = ldap.with_timeout(TIMEOUT).modify(&dn, mods).await?;
                    check("modify guest", res, &[])?;
                }
                // Separate modify: a password change may make ppolicy clear lock state.
                let locked_now = first("pwdAccountLockedTime");
                let lock_mod = match lock {
                    Some(true) if changed || locked_now.as_deref() != Some(LOCKED_TIME) => {
                        Some(Mod::Replace("pwdAccountLockedTime".into(), set(vec![LOCKED_TIME.into()])))
                    }
                    Some(false) if locked_now.is_some() => Some(Mod::Delete("pwdAccountLockedTime".into(), HashSet::new())),
                    _ => None,
                };
                let lock_changed = lock_mod.is_some();
                if let Some(m) = lock_mod {
                    let res = ldap.with_timeout(TIMEOUT).modify(&dn, vec![m]).await?;
                    check("modify guest lock", res, &[RC_NO_SUCH_ATTRIBUTE])?;
                }
                if changed || lock_changed { GuestSync::Updated } else { GuestSync::Unchanged }
            }
        };
        let _ = ldap.unbind().await;
        Ok(outcome)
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
        self.set_service_password(self.node_dn(id), format!("node-{id}"), hash).await
    }

    /// Create or update the replication account of a site satellite with a new `{ARGON2}` password.
    pub async fn set_site_password(&self, id: i64, hash: &str) -> LResult<String> {
        self.set_service_password(self.site_dn(id), format!("site-{id}"), hash).await
    }

    pub async fn delete_site(&self, id: i64) -> LResult<()> {
        let dn = self.site_dn(id);
        self.delete_entry(&dn).await
    }

    async fn set_service_password(&self, dn: String, cn: String, hash: &str) -> LResult<String> {
        if !hash.starts_with("{ARGON2}") {
            return Err(LdapErr::Invalid("service password hash"));
        }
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

    /// Make `der` the only value of `olcTLSCACertificate` (the CA slapd verifies client
    /// certificates against, next to olcTLSCACertificateFile). Returns whether it changed.
    pub async fn set_tls_client_ca(&self, der: &[u8]) -> LResult<bool> {
        const ATTR: &str = "olcTLSCACertificate;binary";
        let mut ldap = self.admin().await?;
        let res = ldap.with_timeout(TIMEOUT).search("cn=config", Scope::Base, "(objectClass=*)", vec![ATTR]).await?;
        let (entries, _) = res.success()?;
        let current: Vec<Vec<u8>> = entries
            .into_iter()
            .next()
            .map(|e| {
                let e = SearchEntry::construct(e);
                e.bin_attrs.into_iter().filter(|(k, _)| k.eq_ignore_ascii_case(ATTR)).flat_map(|(_, v)| v).collect()
            })
            .unwrap_or_default();
        if current.len() == 1 && current[0] == der {
            let _ = ldap.unbind().await;
            return Ok(false);
        }
        let mods: Vec<Mod<Vec<u8>>> = vec![Mod::Replace(ATTR.as_bytes().to_vec(), HashSet::from([der.to_vec()]))];
        let res = ldap.with_timeout(TIMEOUT).modify("cn=config", mods).await?;
        let _ = ldap.unbind().await;
        check("modify config", res, &[])?;
        Ok(true)
    }

    /// Replace olcAccess of the main database.
    pub async fn apply_acls(&self, rules: Vec<String>) -> LResult<()> {
        self.replace_ordered(MDB_CONFIG_DN, "olcAccess", rules).await
    }

    /// Replace an (X-ORDERED) attribute of a cn=config entry with `values`, in order; an empty list
    /// deletes the attribute.
    pub async fn replace_ordered(&self, dn: &str, attr: &str, values: Vec<String>) -> LResult<()> {
        // ldap3 takes a HashSet per modification, so send one value per modification (replace with
        // the first, then add the rest in order) in a single atomic modify.
        let mut mods: Vec<Mod<String>> = Vec::with_capacity(values.len().max(1));
        if values.is_empty() {
            mods.push(Mod::Replace(attr.to_string(), HashSet::new()));
        }
        for (i, v) in values.into_iter().enumerate() {
            if i == 0 {
                mods.push(Mod::Replace(attr.to_string(), set(vec![v])));
            } else {
                mods.push(Mod::Add(attr.to_string(), set(vec![v])));
            }
        }
        let mut ldap = self.admin().await?;
        let res = ldap.with_timeout(TIMEOUT).modify(dn, mods).await?;
        let _ = ldap.unbind().await;
        check("modify config", res, &[])?;
        Ok(())
    }

    /// Values of `attr` of the entry `dn` (base search with manage rights), as returned by slapd
    /// (X-ORDERED values keep their `{n}` prefix). Missing entry = empty.
    pub async fn read_values(&self, dn: &str, attr: &str) -> LResult<Vec<String>> {
        let mut ldap = self.admin().await?;
        let res = ldap.with_timeout(TIMEOUT).search(dn, Scope::Base, "(objectClass=*)", vec![attr]).await?;
        let _ = ldap.unbind().await;
        if res.1.rc == RC_NO_SUCH_OBJECT {
            return Ok(vec![]);
        }
        let (entries, _) = res.success()?;
        let Some(entry) = entries.into_iter().next() else { return Ok(vec![]) };
        let entry = SearchEntry::construct(entry);
        let mut out = entry.attrs.get(attr).cloned().unwrap_or_default();
        if let Some(bin) = entry.bin_attrs.get(attr) {
            out.extend(bin.iter().filter_map(|b| String::from_utf8(b.clone()).ok()));
        }
        Ok(out)
    }

    /// `contextCSN` of the base entry (replication progress of a replica), first value.
    pub async fn context_csn(&self) -> LResult<Option<String>> {
        if !is_valid_base_dn(&self.base) {
            return Err(LdapErr::Invalid("base dn"));
        }
        let mut v = self.read_values(&self.base.clone(), "contextCSN").await?;
        v.sort();
        Ok(v.pop())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_dns() {
        let l = Ldap::new("ldapi://x", "dc=example,dc=org");
        assert_eq!(l.guest_dn("guest12").unwrap(), "cn=guest12,ou=guests,dc=example,dc=org");
        assert!(l.guest_dn("alice").is_err());
        assert!(l.guest_dn("guest").is_err());
        assert!(l.guest_dn("guest1,ou=users").is_err());
        assert!(l.guest_dn(&format!("guest{}", "1".repeat(30))).is_err());
        assert_eq!(l.user_dn("guest12").unwrap(), "cn=guest12,ou=users,dc=example,dc=org");
    }

    #[test]
    fn guest_hashes() {
        let phc = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2g";
        assert_eq!(guest_ldap_hash(phc).as_deref(), Some(format!("{{ARGON2}}{phc}").as_str()));
        assert_eq!(guest_ldap_hash("pbkdf2_sha256$600000$salt$abc"), None);
        assert_eq!(guest_ldap_hash(""), None);
        assert_eq!(guest_ldap_hash("{SSHA}abc"), None);
        // a real hash round-trips through the LDAP verifier
        let h = crate::crypto::hash_password("correct horse battery").unwrap();
        let ldap = guest_ldap_hash(&h).unwrap();
        assert!(crate::crypto::verify_ldap_hash("correct horse battery", &ldap));
        assert!(!crate::crypto::verify_ldap_hash("wrong", &ldap));
    }

    #[test]
    fn guest_mail() {
        let g = |e: &str| LdapGuest { username: "guest1".into(), email: e.into() }.mail();
        assert_eq!(g(" a@b.org ").as_deref(), Some("a@b.org"));
        assert_eq!(g(""), None);
        assert_eq!(g("not an email"), None);
    }
}
