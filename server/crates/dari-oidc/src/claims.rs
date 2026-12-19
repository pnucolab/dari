//! Scopes, claims and the access policy.

use serde_json::{Map, Value, json};

use crate::UserClaims;
use crate::clients::Client;

/// Scopes understood by the provider, in display order.
pub const SUPPORTED_SCOPES: &[&str] = &["openid", "profile", "email", "groups", "offline_access"];

/// Claims that may appear in id_tokens / userinfo.
pub const SUPPORTED_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "auth_time",
    "nonce",
    "at_hash",
    "azp",
    "name",
    "preferred_username",
    "email",
    "email_verified",
    "groups",
    "dari_admin",
    "dari_guest",
];

/// Scope string → deduplicated scopes: the built-in ones in display order, then the others
/// (API scopes) sorted. Whether the others exist is up to the caller.
pub fn normalize_scopes(scope: &str) -> Vec<String> {
    let requested: Vec<&str> = scope.split(' ').filter(|s| !s.is_empty()).collect();
    let mut others: Vec<&str> = requested
        .iter()
        .copied()
        .filter(|s| !SUPPORTED_SCOPES.contains(s))
        .collect();
    others.sort_unstable();
    others.dedup();
    SUPPORTED_SCOPES
        .iter()
        .copied()
        .filter(|s| requested.contains(s))
        .chain(others)
        .map(str::to_string)
        .collect()
}

pub fn has_scope(scopes: &str, s: &str) -> bool {
    scopes.split(' ').any(|x| x == s)
}

/// Every scope of `wanted` is contained in `granted`.
pub fn scopes_subset(wanted: &str, granted: &str) -> bool {
    wanted
        .split(' ')
        .filter(|s| !s.is_empty())
        .all(|s| has_scope(granted, s))
}

/// Union of two scope strings, normalized.
pub fn scopes_union(a: &str, b: &str) -> String {
    normalize_scopes(&format!("{a} {b}")).join(" ")
}

/// Why a user may not use a client.
#[derive(Debug, PartialEq, Eq)]
pub enum Denied {
    Inactive,
    EmailNotVerified,
    NotInAllowedGroup,
}

impl Denied {
    pub fn describe(&self) -> &'static str {
        match self {
            Denied::Inactive => "account is not active",
            Denied::EmailNotVerified => "email address is not verified",
            Denied::NotInAllowedGroup => {
                "user is not a member of a group allowed to use this application"
            }
        }
    }
}

/// Access policy (checked at authorization and again at every token issuance):
/// the user is active, has a verified email or is a guest (admin-vetted account) and, if the
/// client restricts groups, is a member of one of them (guests have no groups, so such clients
/// stay closed to them).
pub fn check_access(client: &Client, user: &UserClaims) -> Result<(), Denied> {
    if !user.is_active {
        return Err(Denied::Inactive);
    }
    if !user.email_verified && !user.is_guest {
        return Err(Denied::EmailNotVerified);
    }
    if let Some(allowed) = &client.allowed_groups
        && !user.group_ids.iter().any(|g| allowed.contains(g))
    {
        return Err(Denied::NotInAllowedGroup);
    }
    Ok(())
}

/// User claims released for the granted scopes (shared by id_token and userinfo).
pub fn user_claims(user: &UserClaims, scopes: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("sub".into(), json!(user.user_id.to_string()));
    if has_scope(scopes, "profile") {
        m.insert("name".into(), json!(user.name));
        m.insert("preferred_username".into(), json!(user.username));
    }
    if has_scope(scopes, "email") {
        m.insert("email".into(), json!(user.email));
        m.insert("email_verified".into(), json!(user.email_verified));
    }
    if has_scope(scopes, "groups") {
        m.insert("groups".into(), json!(user.group_names));
    }
    if user.is_staff {
        m.insert("dari_admin".into(), json!(true));
    }
    if user.is_guest {
        m.insert("dari_guest".into(), json!(true));
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> UserClaims {
        UserClaims {
            user_id: 42,
            username: "alice".into(),
            name: "Alice".into(),
            email: "alice@example.org".into(),
            email_verified: true,
            is_active: true,
            is_staff: false,
            group_ids: vec![1, 2],
            group_names: vec!["lab".into(), "gpu".into()],
            mfa_enrolled: true,
            is_guest: false,
        }
    }

    fn guest() -> UserClaims {
        UserClaims {
            user_id: 77,
            username: "guest3".into(),
            name: "Visitor".into(),
            email: String::new(),
            email_verified: false,
            is_active: true,
            is_staff: false,
            group_ids: vec![],
            group_names: vec![],
            mfa_enrolled: false,
            is_guest: true,
        }
    }

    fn client(groups: Option<Vec<i64>>) -> Client {
        Client {
            id: 1,
            client_id: "c".into(),
            secret_hash: None,
            name: "C".into(),
            redirect_uris: vec![],
            post_logout_redirect_uris: vec![],
            is_public: true,
            require_mfa: false,
            skip_consent: false,
            allowed_groups: groups,
            api_scopes: vec![],
            self_registered: false,
            created_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn scopes() {
        assert_eq!(
            normalize_scopes("wiki.edit email  openid api.x wiki.edit openid groups"),
            vec!["openid", "email", "groups", "api.x", "wiki.edit"]
        );
        assert!(scopes_subset("openid email", "openid profile email"));
        assert!(!scopes_subset("openid groups", "openid profile email"));
        assert_eq!(scopes_union("openid", "email openid"), "openid email");
        assert_eq!(
            scopes_union("openid wiki.edit", "email"),
            "openid email wiki.edit"
        );
    }

    #[test]
    fn claims_per_scope() {
        let u = user();
        let c = user_claims(&u, "openid");
        assert_eq!(c.len(), 1);
        assert_eq!(c["sub"], "42");
        let c = user_claims(&u, "openid profile email groups");
        assert_eq!(c["preferred_username"], "alice");
        assert_eq!(c["name"], "Alice");
        assert_eq!(c["email"], "alice@example.org");
        assert_eq!(c["email_verified"], true);
        assert_eq!(c["groups"], json!(["lab", "gpu"]));
        assert!(!c.contains_key("dari_admin"));
        let mut admin = u.clone();
        admin.is_staff = true;
        assert_eq!(user_claims(&admin, "openid")["dari_admin"], true);
    }

    #[test]
    fn policy() {
        let u = user();
        assert_eq!(check_access(&client(None), &u), Ok(()));
        assert_eq!(check_access(&client(Some(vec![2, 9])), &u), Ok(()));
        assert_eq!(
            check_access(&client(Some(vec![9])), &u),
            Err(Denied::NotInAllowedGroup)
        );
        let mut x = u.clone();
        x.is_active = false;
        assert_eq!(check_access(&client(None), &x), Err(Denied::Inactive));
        let mut x = u.clone();
        x.email_verified = false;
        assert_eq!(
            check_access(&client(None), &x),
            Err(Denied::EmailNotVerified)
        );
    }

    #[test]
    fn guests() {
        let g = guest();
        // admin-vetted: no verified email needed
        assert_eq!(check_access(&client(None), &g), Ok(()));
        // clients restricted to groups stay closed (guests have none)
        assert_eq!(
            check_access(&client(Some(vec![1])), &g),
            Err(Denied::NotInAllowedGroup)
        );
        let mut x = g.clone();
        x.is_active = false;
        assert_eq!(check_access(&client(None), &x), Err(Denied::Inactive));

        let c = user_claims(&g, "openid profile email groups");
        assert_eq!(c["preferred_username"], "guest3");
        assert_eq!(c["email_verified"], false);
        assert_eq!(c["groups"], json!([]));
        assert_eq!(c["dari_guest"], true);
        assert!(!c.contains_key("dari_admin"));
        assert!(!user_claims(&user(), "openid").contains_key("dari_guest"));
        assert!(SUPPORTED_CLAIMS.contains(&"dari_guest"));
    }
}
