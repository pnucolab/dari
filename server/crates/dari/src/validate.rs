//! Input validators. Every value that ends up in an LDAP DN/filter/ACL, a file path or a config file
//! for nodes must pass one of these first.

use std::net::IpAddr;

use base64::Engine;

/// Linux / LDAP user name: `^[a-z][a-z0-9]{0,30}$`
pub fn is_valid_username(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 31
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// Linux / LDAP group name: `^[a-z][a-z0-9_-]{0,30}$`
pub fn is_valid_groupname(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 31
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// Guest portal user names are `guest<N>`.
pub fn is_guest_username(s: &str) -> bool {
    s.strip_prefix("guest").is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

/// Absolute path made of `[A-Za-z0-9._/-]`, no `..` (or `.`) component, not `/`, max 512 chars.
pub fn is_valid_abs_path(s: &str) -> bool {
    if s.len() < 2 || s.len() > 512 || !s.starts_with('/') {
        return false;
    }
    if !s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-')) {
        return false;
    }
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    !s.split('/').any(|c| c == ".." || c == ".")
}

/// Login shell, e.g. `/bin/bash`.
pub fn is_valid_shell(s: &str) -> bool {
    is_valid_abs_path(s) && s.len() <= 128 && !s.ends_with('/')
}

/// DNS host name (or bare label) for servers.
pub fn is_valid_hostname(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// `dc=example,dc=org` style base DN (dc/o/ou components, `[A-Za-z0-9-]` values).
pub fn is_valid_base_dn(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 {
        return false;
    }
    s.split(',').all(|rdn| {
        let Some((attr, val)) = rdn.split_once('=') else { return false };
        matches!(attr, "dc" | "o" | "ou")
            && !val.is_empty()
            && val.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    })
}

pub fn parse_ip(s: &str) -> Option<IpAddr> {
    s.trim().parse::<IpAddr>().ok()
}

/// Pragmatic e-mail check (the address is confirmed by the verification mail anyway).
pub fn is_valid_email(s: &str) -> bool {
    if s.len() > 254 || s.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | '"')) {
        return false;
    }
    let Some((local, domain)) = s.rsplit_once('@') else { return false };
    !local.is_empty() && local.len() <= 64 && !local.contains('@') && is_valid_hostname(domain) && domain.contains('.')
}

/// WireGuard public key: base64 of 32 bytes.
pub fn is_valid_wg_key(s: &str) -> bool {
    s.len() == 44
        && base64::engine::general_purpose::STANDARD
            .decode(s)
            .is_ok_and(|k| k.len() == 32)
}

/// `#rrggbb`
pub fn is_valid_color(s: &str) -> bool {
    s.len() == 7 && s.starts_with('#') && s[1..].bytes().all(|c| c.is_ascii_hexdigit())
}

/// NFS share display name.
pub fn is_valid_share_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Prefix of the LDAP-only lab admin groups (`labadm-<lab>`); regular groups may not use it.
pub const LABADM_PREFIX: &str = "labadm-";

/// Regular group names starting with `labadm-` are reserved.
pub fn is_reserved_groupname(s: &str) -> bool {
    s.starts_with(LABADM_PREFIX)
}

/// `labadm-<lab>` for a valid, non-reserved lab name.
pub fn labadm_name(lab: &str) -> Option<String> {
    (is_valid_groupname(lab) && !is_reserved_groupname(lab)).then(|| format!("{LABADM_PREFIX}{lab}"))
}

/// `labadm-<valid lab name>` (up to 38 characters).
pub fn is_valid_labadm_name(s: &str) -> bool {
    s.strip_prefix(LABADM_PREFIX).is_some_and(|lab| labadm_name(lab).is_some())
}

/// Site display name: 1–64 of `[A-Za-z0-9 ._-]`, no leading/trailing space.
pub fn is_valid_site_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.trim() == s
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b' ' | b'.' | b'_' | b'-'))
}

/// Debian package name: `^[a-z0-9][a-z0-9+.-]{0,62}$`
pub fn is_valid_package_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'.' | b'-'))
}

const SCRATCH_FORBIDDEN: &[&str] = &["/home", "/etc", "/usr", "/var/lib/dari", "/proc", "/sys", "/dev", "/run", "/boot"];

/// Compute-node scratch directory: valid absolute path, no trailing `/`, not `/`, not inside
/// (or equal to) a system location.
pub fn is_valid_scratch_dir(s: &str) -> bool {
    if !is_valid_abs_path(s) || s.ends_with('/') || s.contains("//") {
        return false;
    }
    !SCRATCH_FORBIDDEN.iter().any(|p| s == *p || s.strip_prefix(p).is_some_and(|r| r.starts_with('/')))
}

/// Path given to `nfssudo` (absolute, as seen on the compute node): `^/[A-Za-z0-9._/@+ -]+$`,
/// no `..` component, no `//`, at most 4096 bytes.
pub fn is_valid_nfssudo_path(s: &str) -> bool {
    s.len() >= 2
        && s.len() <= 4096
        && s.starts_with('/')
        && !s.contains("//")
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'@' | b'+' | b' ' | b'-'))
        && !s.split('/').any(|c| c == "..")
}

/// WireGuard interface MTU for nodes: 1280–8920.
pub fn parse_wg_mtu(s: &str) -> Option<u16> {
    s.trim().parse::<u16>().ok().filter(|m| (1280..=8920).contains(m))
}

/// Strip CR/LF and other control characters (mail subjects, log lines).
pub fn single_line(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

static COMMON_PASSWORDS: &str = include_str!("common_passwords.txt");

/// Minimum password length (`PASSWORD_MIN_LENGTH`, default 12), set once by `Config::from_env`.
static MIN_PASSWORD_LEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(12);

pub fn set_min_password_len(n: usize) {
    MIN_PASSWORD_LEN.store(n, std::sync::atomic::Ordering::Relaxed);
}

pub fn min_password_len() -> usize {
    MIN_PASSWORD_LEN.load(std::sync::atomic::Ordering::Relaxed)
}

/// min `PASSWORD_MIN_LENGTH` (default 12), max 256 chars, not equal to the user name, not a common password.
pub fn check_password_policy(password: &str, username: &str) -> Result<(), &'static str> {
    let n = password.chars().count();
    if !(min_password_len()..=256).contains(&n) {
        return Err("weak_password");
    }
    let lower = password.to_lowercase();
    if !username.is_empty() && (lower == username.to_lowercase() || lower.contains(&username.to_lowercase()) && n < username.len() + 4) {
        return Err("weak_password");
    }
    if password.chars().all(|c| c == password.chars().next().unwrap_or(' ')) {
        return Err("weak_password");
    }
    if COMMON_PASSWORDS.lines().map(str::trim).any(|p| !p.is_empty() && p == lower) {
        return Err("weak_password");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        for ok in ["a", "alice", "bob2", "a1234567890123456789012345678901"[..31].as_ref()] {
            assert!(is_valid_username(ok), "{ok}");
        }
        for bad in [
            "", "1abc", "Alice", "al-ice", "al_ice", "al ice", "a*", "a)(uid=*", "cn=x", "ä", "abcdefghijklmnopqrstuvwxyz123456",
        ] {
            assert!(!is_valid_username(bad), "{bad}");
        }
    }

    #[test]
    fn groupnames() {
        assert!(is_valid_groupname("lab-a"));
        assert!(is_valid_groupname("lab_b2"));
        assert!(!is_valid_groupname("-lab"));
        assert!(!is_valid_groupname("Lab"));
        assert!(!is_valid_groupname("lab)(cn=*"));
        assert!(!is_valid_groupname(""));
        assert!(!is_valid_groupname(&"a".repeat(32)));
    }

    #[test]
    fn guests() {
        assert!(is_guest_username("guest1"));
        assert!(is_guest_username("guest42"));
        assert!(!is_guest_username("guest"));
        assert!(!is_guest_username("guestx"));
        assert!(!is_guest_username("alice"));
    }

    #[test]
    fn paths() {
        assert!(is_valid_abs_path("/data/share"));
        assert!(is_valid_abs_path("/mnt/nfs-1/a_b.c/"));
        for bad in ["/", "//", "data", "/data/../etc", "/data/./x", "/a b", "/a;rm", "/a$x", "/a\n", ""] {
            assert!(!is_valid_abs_path(bad), "{bad:?}");
        }
        assert!(is_valid_shell("/bin/bash"));
        assert!(!is_valid_shell("/bin/"));
    }

    #[test]
    fn misc() {
        assert!(is_valid_hostname("gpu1.lab.example.org"));
        assert!(!is_valid_hostname("-bad.example"));
        assert!(!is_valid_hostname("a b"));
        assert!(is_valid_base_dn("dc=example,dc=org"));
        assert!(!is_valid_base_dn("dc=example,dc=org)"));
        assert!(!is_valid_base_dn("cn=admin,dc=x"));
        assert!(is_valid_email("a.b+c@example.org"));
        assert!(!is_valid_email("a@b"));
        assert!(!is_valid_email("a b@example.org"));
        assert!(!is_valid_email("a@example.org\r\nBcc: x@y.z"));
        assert!(is_valid_wg_key("YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="));
        assert!(!is_valid_wg_key("abc"));
        assert!(is_valid_color("#00b600"));
        assert!(!is_valid_color("00b600"));
        assert!(!is_valid_color("#00b60g"));
        assert_eq!(parse_ip("10.0.0.1").map(|i| i.to_string()), Some("10.0.0.1".into()));
        assert!(parse_ip("10.0.0.1/24").is_none());
        assert_eq!(single_line("a\r\nb"), "ab");
    }

    #[test]
    fn phase3_validators() {
        assert!(is_reserved_groupname("labadm-x"));
        assert!(!is_reserved_groupname("lab-a"));
        assert_eq!(labadm_name("lab-a").as_deref(), Some("labadm-lab-a"));
        assert_eq!(labadm_name("labadm-a"), None);
        assert_eq!(labadm_name("Bad"), None);
        let long = "a".repeat(31);
        assert!(is_valid_labadm_name(&format!("labadm-{long}")));
        assert!(!is_valid_labadm_name("labadm-"));
        assert!(!is_valid_labadm_name("labadm-a)(cn=*"));
        assert!(!is_valid_labadm_name("lab-a"));

        assert!(is_valid_site_name("Building A"));
        assert!(is_valid_site_name("b-1.east"));
        assert!(!is_valid_site_name(" lead"));
        assert!(!is_valid_site_name(""));
        assert!(!is_valid_site_name("a;b"));
        assert!(!is_valid_site_name(&"a".repeat(65)));

        for ok in ["vim", "g++", "libc6-dev", "python3.12", "0ad"] {
            assert!(is_valid_package_name(ok), "{ok}");
        }
        for bad in ["", "-x", "Vim", "a b", "a;b", "a_b", "+x", &"a".repeat(64)] {
            assert!(!is_valid_package_name(bad), "{bad}");
        }

        for ok in ["/scratch", "/data/scratch", "/var/tmp/scratch", "/homes", "/var/lib/dari2"] {
            assert!(is_valid_scratch_dir(ok), "{ok}");
        }
        for bad in ["/", "/home", "/home/x", "/etc/x", "/usr", "/var/lib/dari", "/var/lib/dari/x", "/proc/1", "/sys", "/dev/shm",
            "/run/x", "/boot", "/scratch/", "/a/../b", "scratch", "/a b"]
        {
            assert!(!is_valid_scratch_dir(bad), "{bad}");
        }

        for ok in ["/home/alice/a b/c@d+e.txt", "/data/x", "/a/.hidden", "/a/./b"] {
            assert!(is_valid_nfssudo_path(ok), "{ok}");
        }
        for bad in ["", "/", "rel/x", "/a//b", "/a/../b", "/a/..", "/a\nb", "/a;b", "/a$b", "/a*"] {
            assert!(!is_valid_nfssudo_path(bad), "{bad:?}");
        }
        assert!(!is_valid_nfssudo_path(&format!("/{}", "a".repeat(4096))));
        assert_eq!(parse_wg_mtu("1420"), Some(1420));
        assert_eq!(parse_wg_mtu(" 8920 "), Some(8920));
        assert_eq!(parse_wg_mtu("1279"), None);
        assert_eq!(parse_wg_mtu("9000"), None);
        assert_eq!(parse_wg_mtu("x"), None);
    }

    #[test]
    fn password_policy() {
        assert_eq!(check_password_policy("short", "alice"), Err("weak_password"));
        assert_eq!(check_password_policy(&"x".repeat(257), "alice"), Err("weak_password"));
        assert_eq!(check_password_policy("aaaaaaaaaaaaaaaa", "alice"), Err("weak_password"));
        assert_eq!(check_password_policy("alicealice12", "alicealice12"), Err("weak_password"));
        assert_eq!(check_password_policy("password1234", "bob"), Err("weak_password"));
        assert_eq!(check_password_policy("Password1234", "bob"), Err("weak_password"));
        assert_eq!(check_password_policy("qwerty123456", "bob"), Err("weak_password"));
        assert!(check_password_policy("correct horse battery staple", "bob").is_ok());
        assert!(check_password_policy("Tr0ub4dor&3xyz", "alice").is_ok());
        // 12 multi-byte characters are fine
        assert!(check_password_policy("가나다라마바사아자차카타", "alice").is_ok());
    }
}
