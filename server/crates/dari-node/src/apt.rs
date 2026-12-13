//! `apt.install` / `apt.remove` (approved package requests on shared compute servers).
//!
//! Never a shell; the environment is cleared. First a simulation (`apt-get -s`), refused if it
//! would remove anything for an install, remove anything not requested earlier through DARI for
//! a remove, touch a protected or Essential/Priority-required package, or install a package
//! whose candidate does not come from a signed repository. Then the real run.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::process::Command;

pub const REQUESTED_FILE: &str = "/var/lib/dari/requested-packages";
const MAX_OUTPUT: usize = 16 * 1024;
const MAX_PACKAGES: usize = 20;
const LOCK_TIMEOUT: &str = "DPkg::Lock::Timeout=300";

const PROTECTED_EXACT: &[&str] = &[
    "nslcd",
    "libnss-ldapd",
    "libpam-ldapd",
    "nfs-common",
    "nfs-kernel-server",
    "autofs",
    "sudo",
    "apt",
    "dpkg",
    "libc6",
];
const PROTECTED_PREFIX: &[&str] = &[
    "dari-",
    "wireguard",
    "openssh-",
    "systemd",
    "linux-image-",
    "linux-headers-",
];

pub fn valid_package(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'.' | b'-')
        })
}

/// Package name without an `:arch` qualifier.
fn base_name(s: &str) -> &str {
    s.split(':').next().unwrap_or(s)
}

pub fn is_protected(name: &str) -> bool {
    let n = base_name(name);
    PROTECTED_EXACT.contains(&n) || PROTECTED_PREFIX.iter().any(|p| n.starts_with(p))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub install: Vec<String>,
    pub remove: Vec<String>,
}

/// Parse `apt-get -s` output: `Inst <pkg> …`, `Remv <pkg> …`, `Purg <pkg> …`.
pub fn parse_simulation(out: &str) -> Plan {
    let mut plan = Plan::default();
    for line in out.lines() {
        let mut it = line.split_whitespace();
        let (Some(kind), Some(pkg)) = (it.next(), it.next()) else {
            continue;
        };
        let pkg = base_name(pkg).to_string();
        match kind {
            "Inst" => plan.install.push(pkg),
            "Remv" | "Purg" => plan.remove.push(pkg),
            _ => {}
        }
    }
    plan
}

/// Names with `Essential: yes` or `Priority: required` in `apt-cache show` / `dpkg-query`
/// style stanzas.
pub fn parse_essential(out: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    let mut name = String::new();
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("Package:") {
            name = v.trim().to_string();
        } else if (line.eq_ignore_ascii_case("Essential: yes")
            || line.trim().eq_ignore_ascii_case("Priority: required"))
            && !name.is_empty()
        {
            set.insert(name.clone());
        }
    }
    set
}

/// `apt-cache policy <pkgs>` -> package -> URIs of the sources of its candidate version
/// (`None` = no candidate).
pub fn parse_policy(out: &str) -> HashMap<String, Option<Vec<String>>> {
    let mut res: HashMap<String, Option<Vec<String>>> = HashMap::new();
    let mut pkg = String::new();
    let mut candidate: Option<String> = None;
    let mut in_candidate = false;
    for line in out.lines() {
        if !line.starts_with(' ') && line.ends_with(':') {
            pkg = base_name(line.trim_end_matches(':')).to_string();
            candidate = None;
            in_candidate = false;
            res.insert(pkg.clone(), None);
            continue;
        }
        let t = line.trim();
        if let Some(c) = t.strip_prefix("Candidate:") {
            let c = c.trim();
            candidate = if c == "(none)" {
                None
            } else {
                Some(c.to_string())
            };
            if candidate.is_some() {
                res.insert(pkg.clone(), Some(Vec::new()));
            }
            continue;
        }
        if t.starts_with("Installed:") || t.starts_with("Version table:") || t.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let words: Vec<&str> = t.trim_start_matches("*** ").split_whitespace().collect();
        if indent <= 6 {
            // version line: "     1.2-3 500" / " *** 1.2-3 500"
            in_candidate = candidate.as_deref() == words.first().copied();
        } else if in_candidate && words.len() >= 2 && words[0].parse::<i32>().is_ok() {
            // source line: "        500 http://deb.debian.org/debian trixie/main amd64 Packages"
            if let Some(Some(v)) = res.get_mut(&pkg) {
                v.push(words[1].to_string());
            }
        }
    }
    res
}

fn norm_uri(u: &str) -> String {
    u.trim().trim_end_matches('/').to_string()
}

/// URIs of configured sources that are not verified (`trusted=yes`, `allow-insecure=yes`, …)
/// from one-line `.list` and deb822 `.sources` files.
pub fn parse_insecure_sources(file_name: &str, content: &str) -> Vec<String> {
    let insecure_opt = |k: &str, v: &str| {
        matches!(
            k.to_ascii_lowercase().as_str(),
            "trusted" | "allow-insecure" | "allow-weak" | "allow-downgrade-to-insecure"
        ) && v.trim().eq_ignore_ascii_case("yes")
    };
    let mut out = Vec::new();
    if file_name.ends_with(".sources") {
        for stanza in content.split("\n\n") {
            let mut uris = Vec::new();
            let mut insecure = false;
            for line in stanza.lines() {
                let line = line.trim();
                if line.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("URIs") {
                        uris.extend(v.split_whitespace().map(norm_uri));
                    } else if insecure_opt(k, v) {
                        insecure = true;
                    }
                }
            }
            if insecure {
                out.extend(uris);
            }
        }
    } else {
        for line in content.lines() {
            let line = line.trim();
            if !(line.starts_with("deb ") || line.starts_with("deb\t")) {
                continue;
            }
            let rest = line[3..].trim_start();
            let (opts, rest) = match rest.strip_prefix('[') {
                Some(r) => match r.split_once(']') {
                    Some((o, rest)) => (o, rest.trim_start()),
                    None => continue,
                },
                None => ("", rest),
            };
            let insecure = opts
                .split_whitespace()
                .any(|o| o.split_once('=').is_some_and(|(k, v)| insecure_opt(k, v)));
            if insecure && let Some(uri) = rest.split_whitespace().next() {
                out.push(norm_uri(uri));
            }
        }
    }
    out
}

/// Global apt settings that disable signature checks.
pub fn insecure_apt_config(dump: &str) -> Option<String> {
    for line in dump.lines() {
        let l = line.trim();
        for key in [
            "Acquire::AllowInsecureRepositories ",
            "Acquire::AllowDowngradeToInsecureRepositories ",
            "Acquire::AllowWeakRepositories ",
            "APT::Get::AllowUnauthenticated ",
        ] {
            if let Some(v) = l.strip_prefix(key) {
                let v = v
                    .trim_end_matches(';')
                    .trim_matches('"')
                    .to_ascii_lowercase();
                if matches!(v.as_str(), "true" | "yes" | "1") {
                    return Some(key.trim().to_string());
                }
            }
        }
    }
    None
}

pub struct Checks<'a> {
    pub essential: &'a HashSet<String>,
    pub requested_before: &'a HashSet<String>,
    pub policy: &'a HashMap<String, Option<Vec<String>>>,
    pub insecure_uris: &'a [String],
}

/// Decide whether a simulated plan may be executed.
pub fn check_plan(install: bool, plan: &Plan, c: &Checks<'_>) -> Result<(), String> {
    let touched: BTreeSet<&str> = plan
        .install
        .iter()
        .chain(&plan.remove)
        .map(String::as_str)
        .collect();
    if let Some(p) = touched.iter().find(|p| is_protected(p)) {
        return Err(format!(
            "refused: the request would change the protected package {p}"
        ));
    }
    if let Some(p) = touched.iter().find(|p| c.essential.contains(**p)) {
        return Err(format!(
            "refused: the request would change the essential/required package {p}"
        ));
    }
    if install {
        if !plan.remove.is_empty() {
            return Err(format!(
                "refused: installing would remove {}",
                plan.remove.join(" ")
            ));
        }
        for p in &plan.install {
            let Some(Some(sources)) = c.policy.get(p) else {
                return Err(format!("refused: no installation candidate for {p}"));
            };
            let signed = sources.iter().any(|s| {
                (s.starts_with("http://") || s.starts_with("https://") || s.starts_with("file:"))
                    && !c
                        .insecure_uris
                        .iter()
                        .any(|u| norm_uri(s).starts_with(u.as_str()))
            });
            if !signed {
                return Err(format!(
                    "refused: {p} does not come from a signed repository"
                ));
            }
        }
    } else {
        if !plan.install.is_empty() {
            return Err(format!(
                "refused: removing would install {}",
                plan.install.join(" ")
            ));
        }
        if let Some(p) = plan
            .remove
            .iter()
            .find(|p| !c.requested_before.contains(p.as_str()))
        {
            return Err(format!(
                "refused: {p} was not installed through a DARI package request"
            ));
        }
    }
    Ok(())
}

pub struct Output(String);

impl Output {
    fn push(&mut self, s: &str) {
        self.0.push_str(s);
        if !s.ends_with('\n') {
            self.0.push('\n');
        }
    }

    /// The last 16 KiB (the end has the interesting part), cut at a char boundary.
    pub fn finish(self) -> String {
        let s = self.0;
        if s.len() <= MAX_OUTPUT {
            return s;
        }
        let mut start = s.len() - (MAX_OUTPUT - 32);
        while !s.is_char_boundary(start) {
            start += 1;
        }
        format!("[… output truncated …]\n{}", &s[start..])
    }
}

async fn run(
    out: &mut Output,
    prog: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<(bool, String), String> {
    out.push(&format!("$ {prog} {}", args.join(" ")));
    let child = Command::new(prog)
        .args(args)
        .env_clear()
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("{prog}: {e}"))?;
    let res = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| format!("{prog} timed out"))?
        .map_err(|e| format!("{prog}: {e}"))?;
    let stdout = String::from_utf8_lossy(&res.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&res.stderr);
    Ok((res.status.success(), format!("{stdout}{stderr}")))
}

fn read_requested(path: &Path) -> HashSet<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| valid_package(l))
        .map(str::to_string)
        .collect()
}

fn write_requested(path: &Path, set: &HashSet<String>) -> std::io::Result<()> {
    let mut v: Vec<&String> = set.iter().collect();
    v.sort();
    let mut s = String::new();
    for p in v {
        s.push_str(p);
        s.push('\n');
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, s)?;
    std::fs::rename(&tmp, path)
}

fn insecure_sources() -> Vec<String> {
    let mut files: Vec<std::path::PathBuf> = vec!["/etc/apt/sources.list".into()];
    if let Ok(rd) = std::fs::read_dir("/etc/apt/sources.list.d") {
        files.extend(rd.flatten().map(|e| e.path()));
    }
    let mut out = Vec::new();
    for f in files {
        let name = f.to_string_lossy().into_owned();
        if !(name.ends_with(".list") || name.ends_with(".sources")) {
            continue;
        }
        if let Ok(c) = std::fs::read_to_string(&f) {
            out.extend(parse_insecure_sources(&name, &c));
        }
    }
    out
}

/// Execute an `apt.install` / `apt.remove` op. Returns (ok, result JSON).
pub async fn execute(kind: &str, payload: &Value) -> (bool, Value) {
    let mut out = Output(String::new());
    let res = execute_inner(kind, payload, &mut out).await;
    let output = out.finish();
    match res {
        Ok(()) => (
            true,
            json!({"changed": 1, "skipped": 0, "errors": [], "output": output}),
        ),
        Err(e) => (
            false,
            json!({"changed": 0, "skipped": 0, "error_count": 1, "errors": [{"path": "", "error": e}], "output": output}),
        ),
    }
}

async fn execute_inner(kind: &str, payload: &Value, out: &mut Output) -> Result<(), String> {
    let install = match kind {
        "apt.install" => true,
        "apt.remove" => false,
        _ => return Err(format!("unsupported op {kind}")),
    };
    let pkgs: Vec<String> = payload
        .get("packages")
        .and_then(Value::as_array)
        .ok_or("missing packages")?
        .iter()
        .map(|v| {
            v.as_str()
                .filter(|s| valid_package(s))
                .map(str::to_string)
                .ok_or("invalid_package_name")
        })
        .collect::<Result<_, _>>()?;
    if pkgs.is_empty() || pkgs.len() > MAX_PACKAGES {
        return Err("invalid number of packages".into());
    }
    let action = if install { "install" } else { "remove" };
    let long = Duration::from_secs(3600);
    let short = Duration::from_secs(600);

    let (ok, dump) = run(out, "apt-config", &["dump"], short).await?;
    if !ok {
        return Err("apt-config dump failed".into());
    }
    if let Some(k) = insecure_apt_config(&dump) {
        return Err(format!("refused: {k} is enabled in the apt configuration"));
    }
    if install {
        let (ok, o) = run(out, "apt-get", &["-q", "-o", LOCK_TIMEOUT, "update"], long).await?;
        out.push(&o);
        if !ok {
            out.push("warning: apt-get update failed; continuing with the current package lists");
        }
    }

    let mut sim_args = vec!["-s", "-o", LOCK_TIMEOUT, action];
    sim_args.extend(pkgs.iter().map(String::as_str));
    let (ok, sim) = run(out, "apt-get", &sim_args, short).await?;
    out.push(&sim);
    if !ok {
        return Err("simulation failed".into());
    }
    if sim.contains("cannot be authenticated") {
        return Err("refused: some packages cannot be authenticated".into());
    }
    let plan = parse_simulation(&sim);
    if plan.install.is_empty() && plan.remove.is_empty() {
        out.push("nothing to do");
        return Ok(());
    }

    let touched: BTreeSet<&str> = plan
        .install
        .iter()
        .chain(&plan.remove)
        .map(String::as_str)
        .collect();
    let mut show_args = vec!["show", "--no-all-versions"];
    show_args.extend(touched.iter().copied());
    let (_, show) = run(out, "apt-cache", &show_args, short).await?;
    let mut essential = parse_essential(&show);
    let mut q_args = vec![
        "-W",
        "-f=Package: ${Package}\\nEssential: ${Essential}\\nPriority: ${Priority}\\n\\n",
    ];
    q_args.extend(touched.iter().copied());
    if let Ok((_, q)) = run(out, "dpkg-query", &q_args, short).await {
        essential.extend(parse_essential(&q));
    }
    let policy = if install {
        let mut p_args = vec!["policy"];
        p_args.extend(plan.install.iter().map(String::as_str));
        let (ok, pol) = run(out, "apt-cache", &p_args, short).await?;
        if !ok {
            return Err("apt-cache policy failed".into());
        }
        parse_policy(&pol)
    } else {
        HashMap::new()
    };
    let requested_path = Path::new(REQUESTED_FILE);
    let mut requested = read_requested(requested_path);
    let insecure = insecure_sources();
    check_plan(
        install,
        &plan,
        &Checks {
            essential: &essential,
            requested_before: &requested,
            policy: &policy,
            insecure_uris: &insecure,
        },
    )?;

    let mut real = vec!["-y", "-q", "-o", LOCK_TIMEOUT];
    if install {
        real.extend([
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            "--no-remove",
        ]);
    }
    real.push(action);
    real.extend(pkgs.iter().map(String::as_str));
    let (ok, o) = run(out, "apt-get", &real, long).await?;
    out.push(&o);
    if !ok {
        return Err(format!("apt-get {action} failed"));
    }
    if install {
        requested.extend(pkgs.iter().cloned());
    } else {
        for p in &pkgs {
            requested.remove(p);
        }
    }
    if let Err(e) = write_requested(requested_path, &requested) {
        out.push(&format!("warning: could not update {REQUESTED_FILE}: {e}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIM_INSTALL: &str = "\
NOTE: This is only a simulation!
Reading package lists...
The following NEW packages will be installed:
  htop libnl-3-200
Inst libnl-3-200 (3.7.0-2 Debian:13.0/stable [amd64])
Inst htop (3.4.1-4 Debian:13.0/stable [amd64])
Conf libnl-3-200 (3.7.0-2 Debian:13.0/stable [amd64])
Conf htop (3.4.1-4 Debian:13.0/stable [amd64])
";

    const POLICY: &str = "\
htop:
  Installed: (none)
  Candidate: 3.4.1-4
  Version table:
     3.4.1-4 500
        500 http://deb.debian.org/debian trixie/main amd64 Packages
libnl-3-200:
  Installed: (none)
  Candidate: 3.7.0-2
  Version table:
     3.7.0-2 500
        500 http://local.example/repo trixie/main amd64 Packages
     3.6.0-1 100
        100 http://deb.debian.org/debian bookworm/main amd64 Packages
ghost:
  Installed: (none)
  Candidate: (none)
  Version table:
localonly:
  Installed: 1.0
  Candidate: 1.0
  Version table:
 *** 1.0 100
        100 /var/lib/dpkg/status
";

    fn checks<'a>(
        ess: &'a HashSet<String>,
        req: &'a HashSet<String>,
        pol: &'a HashMap<String, Option<Vec<String>>>,
        insecure: &'a [String],
    ) -> Checks<'a> {
        Checks {
            essential: ess,
            requested_before: req,
            policy: pol,
            insecure_uris: insecure,
        }
    }

    #[test]
    fn package_names() {
        assert!(valid_package("htop"));
        assert!(valid_package("libstdc++6"));
        assert!(valid_package("python3.13"));
        assert!(!valid_package("-o"));
        assert!(!valid_package("Htop"));
        assert!(!valid_package("a b"));
        assert!(!valid_package("pkg=1.0"));
        assert!(!valid_package(&"a".repeat(64)));
    }

    #[test]
    fn simulation_parsing() {
        let plan = parse_simulation(SIM_INSTALL);
        assert_eq!(plan.install, vec!["libnl-3-200", "htop"]);
        assert!(plan.remove.is_empty());
        let p = parse_simulation("Remv foo [1.0]\nPurg bar:amd64 [2]\nInst libc6:i386 (2.41)\n");
        assert_eq!(p.remove, vec!["foo", "bar"]);
        assert_eq!(p.install, vec!["libc6"]);
    }

    #[test]
    fn protected_packages() {
        for p in [
            "dari-compute-node",
            "nslcd",
            "openssh-server",
            "systemd-resolved",
            "systemd",
            "linux-image-amd64",
            "linux-headers-6.12",
            "wireguard-tools",
            "sudo",
            "libc6:amd64",
            "apt",
            "dpkg",
            "autofs",
            "nfs-common",
        ] {
            assert!(is_protected(p), "{p}");
        }
        for p in ["htop", "aptitude", "sudoku", "libc6-dev", "nslcd-utils"] {
            assert!(!is_protected(p), "{p}");
        }
    }

    #[test]
    fn policy_parsing() {
        let pol = parse_policy(POLICY);
        assert_eq!(
            pol["htop"],
            Some(vec!["http://deb.debian.org/debian".to_string()])
        );
        assert_eq!(
            pol["libnl-3-200"],
            Some(vec!["http://local.example/repo".to_string()])
        );
        assert_eq!(pol["ghost"], None);
        assert_eq!(
            pol["localonly"],
            Some(vec!["/var/lib/dpkg/status".to_string()])
        );
    }

    #[test]
    fn insecure_sources_parsing() {
        let list = "deb http://deb.debian.org/debian trixie main\n\
                    deb [trusted=yes arch=amd64] http://local.example/repo/ trixie main\n\
                    # deb [trusted=yes] http://commented/ x y\n\
                    deb [signed-by=/k.gpg] https://ok.example/ x y\n";
        assert_eq!(
            parse_insecure_sources("/etc/apt/sources.list", list),
            vec!["http://local.example/repo"]
        );
        let sources = "Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie\nComponents: main\n\n\
                       Types: deb\nURIs: https://a.example/x http://b.example\nSuites: s\nTrusted: yes\n";
        assert_eq!(
            parse_insecure_sources("/etc/apt/sources.list.d/x.sources", sources),
            vec!["https://a.example/x", "http://b.example"]
        );
        assert_eq!(
            insecure_apt_config("APT::Get::AllowUnauthenticated \"true\";\nFoo \"1\";"),
            Some("APT::Get::AllowUnauthenticated".into())
        );
        assert_eq!(
            insecure_apt_config("Acquire::AllowInsecureRepositories \"false\";"),
            None
        );
    }

    #[test]
    fn install_checks() {
        let plan = parse_simulation(SIM_INSTALL);
        let pol = parse_policy(POLICY);
        let ess = HashSet::new();
        let req = HashSet::new();
        assert_eq!(
            check_plan(true, &plan, &checks(&ess, &req, &pol, &[])),
            Ok(())
        );
        // a dependency from a trusted=yes source is refused
        let insecure = vec!["http://local.example/repo".to_string()];
        assert!(
            check_plan(true, &plan, &checks(&ess, &req, &pol, &insecure))
                .unwrap_err()
                .contains("signed")
        );
        // no candidate / only the dpkg status file
        let p = Plan {
            install: vec!["ghost".into()],
            remove: vec![],
        };
        assert!(
            check_plan(true, &p, &checks(&ess, &req, &pol, &[]))
                .unwrap_err()
                .contains("candidate")
        );
        let p = Plan {
            install: vec!["localonly".into()],
            remove: vec![],
        };
        assert!(check_plan(true, &p, &checks(&ess, &req, &pol, &[])).is_err());
        // removals during an install
        let p = Plan {
            install: vec!["htop".into()],
            remove: vec!["foo".into()],
        };
        assert!(
            check_plan(true, &p, &checks(&ess, &req, &pol, &[]))
                .unwrap_err()
                .contains("remove")
        );
        // protected dependency
        let p = Plan {
            install: vec!["htop".into(), "systemd-boot".into()],
            remove: vec![],
        };
        assert!(
            check_plan(true, &p, &checks(&ess, &req, &pol, &[]))
                .unwrap_err()
                .contains("protected")
        );
        // essential
        let ess: HashSet<String> =
            parse_essential("Package: htop\nEssential: yes\n\nPackage: x\nPriority: optional\n");
        assert!(ess.contains("htop") && !ess.contains("x"));
        assert!(
            check_plan(true, &plan, &checks(&ess, &req, &pol, &[]))
                .unwrap_err()
                .contains("essential")
        );
        let ess = parse_essential("Package: mawk\nPriority: required\n");
        assert!(ess.contains("mawk"));
    }

    #[test]
    fn remove_checks() {
        let pol = HashMap::new();
        let ess = HashSet::new();
        let req: HashSet<String> = ["htop".to_string(), "libnl-3-200".to_string()].into();
        let p = parse_simulation("Remv htop [3.4.1-4]\nRemv libnl-3-200 [3.7.0-2]\n");
        assert_eq!(
            check_plan(false, &p, &checks(&ess, &req, &pol, &[])),
            Ok(())
        );
        let p = parse_simulation("Remv htop [3.4.1-4]\nRemv vim [2]\n");
        assert!(
            check_plan(false, &p, &checks(&ess, &req, &pol, &[]))
                .unwrap_err()
                .contains("vim")
        );
        let req: HashSet<String> = ["openssh-server".to_string()].into();
        let p = parse_simulation("Remv openssh-server [1]\n");
        assert!(
            check_plan(false, &p, &checks(&ess, &req, &pol, &[]))
                .unwrap_err()
                .contains("protected")
        );
    }

    #[test]
    fn output_truncation() {
        let mut o = Output(String::new());
        o.push(&"é".repeat(20_000));
        let s = o.finish();
        assert!(s.len() <= MAX_OUTPUT);
        assert!(s.starts_with("[… output truncated …]"));
    }
}
