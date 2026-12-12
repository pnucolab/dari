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
];

/// Requested scope string → supported scopes (unknown ones dropped, deduplicated, ordered).
pub fn normalize_scopes(scope: &str) -> Vec<String> {
    let requested: Vec<&str> = scope.split(' ').filter(|s| !s.is_empty()).collect();
    SUPPORTED_SCOPES
        .iter()
        .filter(|s| requested.contains(s))
        .map(|s| s.to_string())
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
/// the user is active, has a verified email and, if the client restricts groups,
/// is a member of one of them.
pub fn check_access(client: &Client, user: &UserClaims) -> Result<(), Denied> {
    if !user.is_active {
        return Err(Denied::Inactive);
    }
    if !user.email_verified {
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
            created_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn scopes() {
        assert_eq!(
            normalize_scopes("email  openid foo openid groups"),
            vec!["openid", "email", "groups"]
        );
        assert!(scopes_subset("openid email", "openid profile email"));
        assert!(!scopes_subset("openid groups", "openid profile email"));
        assert_eq!(scopes_union("openid", "email openid"), "openid email");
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
}
