//! nfssudo command line (shared by the CLI for an early check and by labd, which decides).

use crate::{mode, paths};

pub const MAX_PATHS: usize = 256;

pub const USAGE: &str = "\
usage: nfssudo <command> [-R] [ARG] PATH...
  chown [-R] USER[:GROUP] PATH...  change the owner (USER must be a member of the entry's lab)
  chgrp [-R] GROUP PATH...         change the group (GROUP must be a lab you administer)
  chmod [-R] MODE PATH...          octal (at most 2777) or symbolic (e.g. g+w,o-rwx);
                                   setuid and sticky bits are never set
  rm [-r] PATH...                  remove files (-r: directories, recursively)
  takeover [-R] PATH...            make yourself the owner
  fixperm PATH...                  lab permissions, recursively: setgid directories and ACLs
                                   for the lab and its admins
  log                              recent lab admin activity of your labs
  logout                           forget the cached authorisation (valid 5 minutes)
nfssudo runs the operation as root on the NFS server, but only on entries whose group is a lab
you administer; other entries are skipped. Paths must be on DARI NFS shares or home directories.";

pub const OPS: &[&str] = &["chown", "chgrp", "chmod", "rm", "takeover", "fixperm"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    Op {
        op: String,
        recursive: bool,
        args: Vec<String>,
        paths: Vec<String>,
    },
    Log,
    Logout,
    Help,
}

fn valid_chown_spec(s: &str) -> bool {
    match s.split_once(':') {
        Some((u, g)) => paths::valid_username(u) && paths::valid_groupname(g),
        None => paths::valid_username(s),
    }
}

/// Parse the words after `nfssudo`. Errors are usage errors (exit status 2).
pub fn parse(argv: &[String]) -> Result<Cmd, String> {
    let Some(first) = argv.first() else {
        return Err("missing command".into());
    };
    match first.as_str() {
        "-h" | "--help" | "help" => return Ok(Cmd::Help),
        "log" | "logout" if argv.len() > 1 => return Err(format!("{first} takes no arguments")),
        "log" => return Ok(Cmd::Log),
        "logout" | "-k" => return Ok(Cmd::Logout),
        op if OPS.contains(&op) => {}
        other => return Err(format!("unsupported command {other:?}")),
    }
    let op = first.as_str();
    let takes_arg = matches!(op, "chown" | "chgrp" | "chmod");
    let may_recurse = op != "fixperm";
    let mut recursive = false;
    let mut opts_done = false;
    let mut words: Vec<String> = Vec::new();
    for a in &argv[1..] {
        if !opts_done && a == "--" {
            opts_done = true;
            continue;
        }
        if !opts_done && may_recurse && matches!(a.as_str(), "-R" | "-r" | "--recursive") {
            recursive = true;
            continue;
        }
        // `chmod -w file`: a mode that looks like an option
        let is_mode = op == "chmod" && words.is_empty() && mode::parse(a).is_ok();
        if !opts_done && a.starts_with('-') && a.len() > 1 && !is_mode {
            return Err(format!("{op}: unknown option {a:?}"));
        }
        words.push(a.clone());
    }
    let mut args = Vec::new();
    if takes_arg {
        if words.is_empty() {
            return Err(format!("{op}: missing argument"));
        }
        let a = words.remove(0);
        let ok = match op {
            "chown" => valid_chown_spec(&a),
            "chgrp" => paths::valid_groupname(&a),
            _ => mode::parse(&a).is_ok(),
        };
        if !ok {
            return Err(match op {
                "chmod" => format!(
                    "chmod: invalid mode {a:?} (octal at most 2777 or symbolic like g+w,o-rwx; no setuid/sticky)"
                ),
                "chown" => format!("chown: invalid owner {a:?} (USER or USER:GROUP)"),
                _ => format!("chgrp: invalid group {a:?}"),
            });
        }
        args.push(a);
    }
    if words.is_empty() {
        return Err(format!("{op}: missing path"));
    }
    if words.len() > MAX_PATHS {
        return Err(format!("{op}: at most {MAX_PATHS} paths"));
    }
    Ok(Cmd::Op {
        op: op.to_string(),
        recursive,
        args,
        paths: words,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Cmd, String> {
        parse(&s.split_whitespace().map(str::to_string).collect::<Vec<_>>())
    }

    #[test]
    fn parses_ops() {
        assert_eq!(
            p("chown -R alice:lab-a d1 d2").unwrap(),
            Cmd::Op {
                op: "chown".into(),
                recursive: true,
                args: vec!["alice:lab-a".into()],
                paths: vec!["d1".into(), "d2".into()]
            }
        );
        assert_eq!(
            p("chmod -w f").unwrap(),
            Cmd::Op {
                op: "chmod".into(),
                recursive: false,
                args: vec!["-w".into()],
                paths: vec!["f".into()]
            }
        );
        assert_eq!(
            p("rm -r -- -weird").unwrap(),
            Cmd::Op {
                op: "rm".into(),
                recursive: true,
                args: vec![],
                paths: vec!["-weird".into()]
            }
        );
        assert_eq!(
            p("fixperm proj").unwrap(),
            Cmd::Op {
                op: "fixperm".into(),
                recursive: false,
                args: vec![],
                paths: vec!["proj".into()]
            }
        );
        assert_eq!(p("log").unwrap(), Cmd::Log);
        assert_eq!(p("logout").unwrap(), Cmd::Logout);
        assert_eq!(p("--help").unwrap(), Cmd::Help);
    }

    #[test]
    fn refuses_bad_input() {
        for bad in [
            "",
            "apt install x",
            "cp a b",
            "chmod 4755 f",
            "chmod u+s f",
            "chmod g+w",
            "chown :lab f",
            "chown Alice f",
            "chgrp lab.a f",
            "rm -f x",
            "fixperm -R x",
            "takeover",
            "log x",
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }
}
