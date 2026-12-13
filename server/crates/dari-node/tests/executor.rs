//! Executor integration tests in a temp dir. Unprivileged they use the caller's primary group as
//! "the lab" and a supplementary group as "another lab"; as root (container) real DARI-range ids.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown, symlink};
use std::path::{Path, PathBuf};

use dari_node::acl::{self, Acl};
use dari_node::fsops::{self, NfsJob, NfsOp, Outcome};
use dari_node::home::Homes;
use dari_node::mode;

struct Env {
    base: PathBuf,
    root: PathBuf,
    lab: u32,
    other: u32,
    is_root: bool,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn groups() -> (u32, Option<u32>, bool) {
    let is_root = rustix::process::geteuid().is_root();
    if is_root {
        return (70001, Some(70002), true);
    }
    let primary = rustix::process::getgid().as_raw();
    let other = rustix::process::getgroups()
        .unwrap_or_default()
        .into_iter()
        .map(|g| g.as_raw())
        .find(|g| *g != primary);
    (primary, other, false)
}

fn setgid(p: &Path, g: u32) {
    lchown(p, None, Some(g)).unwrap();
}

fn mode_of(p: &Path) -> u32 {
    fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

/// export/
///   lab/            (lab)
///     f1            (lab, 0644)
///     sub/          (lab)
///       f2          (lab, 0600)
///     foreign.txt   (other, 0644)
///     fdir/         (other)
///       g           (lab, 0644)
///     evil -> ../../outside
/// outside/secret    (lab, 0600)  — must never be touched
fn setup(name: &str) -> Option<Env> {
    let (lab, other, is_root) = groups();
    let Some(other) = other else {
        eprintln!("skipping: no supplementary group to act as another lab");
        return None;
    };
    let base = std::env::temp_dir().join(format!("dari-node-it-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("export");
    fs::create_dir_all(root.join("lab/sub")).unwrap();
    fs::create_dir_all(root.join("lab/fdir")).unwrap();
    fs::create_dir_all(base.join("outside")).unwrap();
    for (p, m) in [
        ("lab/f1", 0o644),
        ("lab/sub/f2", 0o600),
        ("lab/foreign.txt", 0o644),
        ("lab/fdir/g", 0o644),
    ] {
        fs::write(root.join(p), "x").unwrap();
        fs::set_permissions(root.join(p), fs::Permissions::from_mode(m)).unwrap();
    }
    fs::write(base.join("outside/secret"), "s").unwrap();
    fs::set_permissions(
        base.join("outside/secret"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    symlink("../../outside", root.join("lab/evil")).unwrap();
    for p in [
        "lab",
        "lab/f1",
        "lab/sub",
        "lab/sub/f2",
        "lab/fdir/g",
        "lab/evil",
    ] {
        setgid(&root.join(p), lab);
    }
    setgid(&base.join("outside/secret"), lab);
    setgid(&base.join("outside"), lab);
    for p in ["lab/foreign.txt", "lab/fdir"] {
        setgid(&root.join(p), other);
    }
    for p in [
        "export",
        "export/lab",
        "export/lab/sub",
        "export/lab/fdir",
        "outside",
    ] {
        fs::set_permissions(base.join(p), fs::Permissions::from_mode(0o755)).unwrap();
    }
    Some(Env {
        base,
        root,
        lab,
        other,
        is_root,
    })
}

fn job(env: &Env, op: NfsOp, recursive: bool, paths: &[&str]) -> NfsJob {
    NfsJob {
        op,
        recursive,
        root: env.root.clone(),
        rel_paths: paths.iter().map(|s| s.to_string()).collect(),
        allowed_gids: HashSet::from([env.lab]),
        home_root: None,
        min_gid: 0,
    }
}

fn run(j: &NfsJob) -> Outcome {
    fsops::run(j).unwrap()
}

fn chmod(s: &str) -> NfsOp {
    NfsOp::Chmod(mode::parse(s).unwrap())
}

#[test]
fn chmod_recursive_filters_by_group_and_never_follows_symlinks() {
    let Some(env) = setup("chmod") else { return };
    let r = &env.root;
    let o = run(&job(&env, chmod("g+w,o-rwx"), true, &["lab"]));
    assert_eq!(o.error_count, 0, "{:?}", o.errors);
    assert_eq!(mode_of(&r.join("lab")), 0o770);
    assert_eq!(mode_of(&r.join("lab/f1")), 0o660);
    assert_eq!(mode_of(&r.join("lab/sub")), 0o770);
    assert_eq!(mode_of(&r.join("lab/sub/f2")), 0o620);
    // the lab entry inside another lab's directory is still the lab's
    assert_eq!(mode_of(&r.join("lab/fdir/g")), 0o660);
    // other lab's entries untouched
    assert_eq!(mode_of(&r.join("lab/foreign.txt")), 0o644);
    assert_eq!(mode_of(&r.join("lab/fdir")), 0o755);
    // never through the symlink
    assert_eq!(mode_of(&env.base.join("outside/secret")), 0o600);
    assert_eq!(mode_of(&env.base.join("outside")), 0o755);
    assert_eq!(o.changed, 5);
    assert_eq!(o.skipped, 3, "foreign.txt, fdir, evil");

    // a path through a symlink is refused (skipped), the target stays untouched
    let o = run(&job(
        &env,
        chmod("777"),
        false,
        &["lab/evil/secret", "lab/evil"],
    ));
    assert_eq!((o.changed, o.skipped), (0, 2));
    assert_eq!(mode_of(&env.base.join("outside/secret")), 0o600);

    // setgid only on directories; setuid/sticky never
    let o = run(&job(&env, chmod("2775"), false, &["lab/f1", "lab/sub"]));
    assert_eq!(o.error_count, 0);
    assert_eq!(mode_of(&r.join("lab/f1")), 0o775);
    assert_eq!(mode_of(&r.join("lab/sub")), 0o2775);

    // missing path -> error with the relative path
    let o = run(&job(&env, chmod("700"), false, &["lab/nope"]));
    assert_eq!(o.error_count, 1);
    assert_eq!(o.errors[0].0, "lab/nope");

    // "." = the export root itself (group of the test's export dir is not the lab -> skipped
    // unless it happens to be)
    let o = run(&job(&env, chmod("755"), false, &["."]));
    assert_eq!(o.error_count, 0);
}

#[test]
fn chgrp_only_to_allowed_groups() {
    let Some(env) = setup("chgrp") else { return };
    let mut j = job(&env, NfsOp::Chgrp { gid: env.other }, true, &["lab/f1"]);
    let o = run(&j);
    assert_eq!(o.error_count, 1, "target group not allowed");
    assert_eq!(
        fs::metadata(env.root.join("lab/f1")).unwrap().gid(),
        env.lab
    );
    // with both groups allowed, foreign entries may be moved to the lab and vice versa
    j.allowed_gids.insert(env.other);
    j.op = NfsOp::Chgrp { gid: env.lab };
    j.rel_paths = vec!["lab/fdir".into()];
    let o = run(&j);
    assert_eq!(o.error_count, 0, "{:?}", o.errors);
    assert_eq!(
        fs::metadata(env.root.join("lab/fdir")).unwrap().gid(),
        env.lab
    );
}

#[test]
fn chown_and_takeover_membership_rules() {
    let Some(env) = setup("chown") else { return };
    let me = rustix::process::geteuid().as_raw();
    let target = if env.is_root { 70010 } else { me };
    // target not a member of the entry's lab -> error, nothing changed
    let op = NfsOp::Chown {
        uid: target,
        gid: None,
        targets: HashMap::new(),
    };
    let o = run(&job(&env, op, false, &["lab/f1"]));
    assert_eq!(o.error_count, 1);
    // member -> ok (a no-op when unprivileged: we already own it)
    let targets = HashMap::from([(env.lab, HashSet::from([target]))]);
    let op = NfsOp::Chown {
        uid: target,
        gid: None,
        targets,
    };
    let o = run(&job(&env, op, true, &["lab"]));
    assert_eq!(o.error_count, 0, "{:?}", o.errors);
    assert_eq!(
        fs::metadata(env.root.join("lab/sub/f2")).unwrap().uid(),
        target
    );
    assert_eq!(
        fs::metadata(env.root.join("lab/foreign.txt"))
            .unwrap()
            .uid(),
        me
    );
    // the symlink itself is never changed
    assert_eq!(
        fs::symlink_metadata(env.root.join("lab/evil"))
            .unwrap()
            .uid(),
        me
    );
    if env.is_root {
        let o = run(&job(
            &env,
            NfsOp::Takeover { uid: 70020 },
            false,
            &["lab/f1"],
        ));
        assert_eq!(o.changed, 1);
        assert_eq!(fs::metadata(env.root.join("lab/f1")).unwrap().uid(), 70020);
        assert_eq!(
            fs::metadata(env.base.join("outside/secret")).unwrap().uid(),
            0
        );
    }
}

#[test]
fn rm_semantics() {
    let Some(env) = setup("rm") else { return };
    let r = &env.root;
    // never the export root, directories only with -r
    let o = run(&job(&env, NfsOp::Rm, true, &["."]));
    assert_eq!(o.error_count, 1);
    let o = run(&job(&env, NfsOp::Rm, false, &["lab/sub"]));
    assert_eq!(o.error_count, 1);
    assert!(r.join("lab/sub").exists());
    // other lab's file: skipped
    let o = run(&job(&env, NfsOp::Rm, false, &["lab/foreign.txt"]));
    assert_eq!((o.changed, o.skipped), (0, 1));
    assert!(r.join("lab/foreign.txt").exists());

    let o = run(&job(&env, NfsOp::Rm, true, &["lab"]));
    assert_eq!(o.error_count, 0, "{:?}", o.errors);
    // lab entries gone, including the lab file inside the foreign dir and the symlink itself
    assert!(!r.join("lab/f1").exists());
    assert!(!r.join("lab/sub").exists());
    assert!(!r.join("lab/fdir/g").exists());
    assert!(fs::symlink_metadata(r.join("lab/evil")).is_err());
    // foreign entries remain, so do the directories holding them
    assert!(r.join("lab/foreign.txt").exists());
    assert!(r.join("lab/fdir").is_dir());
    assert!(r.join("lab").is_dir());
    // the symlink target was not followed
    assert!(env.base.join("outside/secret").exists());
    assert_eq!(o.changed, 5, "f1, sub/f2, sub, fdir/g, evil");

    // a home directory itself is never removed
    let mut j = job(&env, NfsOp::Rm, true, &["lab"]);
    j.home_root = Some(r.to_string_lossy().into_owned());
    let o = run(&j);
    assert_eq!(o.error_count, 1);
    assert!(r.join("lab").is_dir());
}

#[test]
fn fixperm_sets_setgid_and_acls() {
    let Some(env) = setup("fixperm") else { return };
    let r = &env.root;
    let adm = 90001;
    let op = NfsOp::Fixperm {
        labadm: HashMap::from([(env.lab, adm)]),
    };
    let o = run(&job(&env, op.clone(), false, &["lab"]));
    if o.errors
        .iter()
        .any(|(_, e)| e.contains("not supported") || e.contains("Operation not supported"))
    {
        eprintln!("skipping: no POSIX ACL support on {}", r.display());
        return;
    }
    assert_eq!(o.error_count, 0, "{:?}", o.errors);
    assert_eq!(mode_of(&r.join("lab")) & 0o2000, 0o2000);
    assert_eq!(mode_of(&r.join("lab/sub")) & 0o2000, 0o2000);
    assert_eq!(
        mode_of(&r.join("lab/fdir")) & 0o2000,
        0,
        "other lab's dir untouched"
    );

    let get = |p: &Path, name: &str| -> Option<Acl> {
        let mut buf = vec![0u8; 4096];
        let n = rustix::fs::lgetxattr(p, name, &mut buf[..]).ok()?;
        Some(Acl::decode(&buf[..n]).unwrap())
    };
    let named = |a: &Acl, gid: u32| {
        a.entries
            .iter()
            .find(|e| e.tag == acl::GROUP && e.id == gid)
            .map(|e| e.perm)
    };
    let a = get(&r.join("lab/f1"), acl::XATTR_ACCESS).expect("access ACL on f1");
    assert_eq!(named(&a, adm), Some(6), "rw- on a non-executable file");
    let a = get(&r.join("lab/sub"), acl::XATTR_ACCESS).expect("access ACL on sub");
    assert_eq!(named(&a, adm), Some(7));
    let d = get(&r.join("lab/sub"), acl::XATTR_DEFAULT).expect("default ACL on sub");
    assert_eq!(named(&d, env.lab), Some(7));
    assert_eq!(named(&d, adm), Some(7));
    assert!(d.entries.iter().any(|e| e.tag == acl::MASK && e.perm == 7));
    assert!(get(&r.join("lab/foreign.txt"), acl::XATTR_ACCESS).is_none());
    assert!(get(&env.base.join("outside/secret"), acl::XATTR_ACCESS).is_none());
    // new files in the directory inherit the lab ACLs
    fs::write(r.join("lab/sub/new"), "n").unwrap();
    let a = get(&r.join("lab/sub/new"), acl::XATTR_ACCESS).expect("inherited ACL");
    assert!(named(&a, adm).is_some());
    // idempotent
    let o = run(&job(&env, op, false, &["lab"]));
    assert_eq!(o.error_count, 0);
    assert_eq!(
        o.changed, 1,
        "only the new file (inherited rwx entry) changes: {o:?}"
    );
}

#[test]
fn home_ops_fd_based() {
    let base = std::env::temp_dir().join(format!("dari-node-it-home-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("dari-home");
    let skel = base.join("skel");
    fs::create_dir_all(skel.join("sub")).unwrap();
    fs::create_dir_all(&root).unwrap();
    fs::write(skel.join(".bashrc"), "x").unwrap();
    fs::write(skel.join("sub/f"), "y").unwrap();
    symlink("/etc/passwd", skel.join("link")).unwrap();
    let homes = Homes {
        root: root.clone(),
        skel,
    };
    let (uid, gid) = if rustix::process::geteuid().is_root() {
        (70001, 70001)
    } else {
        (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        )
    };
    assert!(homes.provision("alice", uid, gid).unwrap());
    assert!(!homes.provision("alice", uid, gid).unwrap(), "idempotent");
    assert_eq!(fs::read_to_string(root.join("alice/sub/f")).unwrap(), "y");
    assert!(
        fs::symlink_metadata(root.join("alice/link"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(mode_of(&root.join("alice")), 0o750);
    assert!(homes.provision("../etc", uid, gid).is_err());
    assert!(homes.provision("bob", 0, 0).is_err());
    assert!(homes.rename("alice", "alice2").unwrap());
    assert!(!homes.rename("nobody", "x").unwrap());
    // transfer: carol's home into alice2/carol-backup
    homes.provision("carol", uid, gid).unwrap();
    fs::write(root.join("carol/data"), "d").unwrap();
    assert!(homes.transfer("alice2", "carol", uid, gid).unwrap());
    assert_eq!(
        fs::read_to_string(root.join("alice2/carol-backup/data")).unwrap(),
        "d"
    );
    assert!(!root.join("carol").exists());
    // archive + remove; a symlink inside must not be followed
    symlink(base.join("skel"), root.join("alice2/escape")).unwrap();
    assert!(homes.archive_remove("alice2").unwrap());
    assert!(!root.join("alice2").exists());
    assert!(
        base.join("skel/.bashrc").exists(),
        "symlink target untouched"
    );
    let archive = root.join(".archive/alice2.tar.gz");
    assert!(archive.exists());
    let gz = flate2::read::GzDecoder::new(fs::File::open(&archive).unwrap());
    let mut names: Vec<String> = tar::Archive::new(gz)
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert!(
        names.contains(&"alice2/carol-backup/data".to_string()),
        "{names:?}"
    );
    assert!(names.contains(&"alice2/escape".to_string()));
    assert!(!names.iter().any(|n| n.contains("skel")));
    assert_eq!(mode_of(&root.join(".archive")), 0o700);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn chown_follows_gid_of_entry_for_membership() {
    // payload parsing: allowed gids below 70000 are dropped, chown targets read from args
    let p = serde_json::json!({
        "op": "chown", "recursive": true, "rel_root": "/srv/lab", "rel_paths": ["a", "."],
        "allowed_gids": [70001, 1000], "caller_uid": 70005,
        "args": {"uid": 70010, "gid": null, "chown_targets": {"70001": [70010, 70011]}}
    });
    let j = fsops::parse_payload("nfs.chown", &p, None).unwrap();
    assert_eq!(j.allowed_gids, HashSet::from([70001]));
    match j.op {
        NfsOp::Chown { uid, gid, targets } => {
            assert_eq!((uid, gid), (70010, None));
            assert_eq!(targets[&70001], HashSet::from([70010, 70011]));
        }
        other => panic!("{other:?}"),
    }
    let low = serde_json::json!({"rel_root": "/srv/lab", "rel_paths": ["a"], "allowed_gids": [70001], "args": {"uid": 0}});
    assert!(fsops::parse_payload("nfs.chown", &low, None).is_err());
    let fx = serde_json::json!({"rel_root": "/srv/lab", "rel_paths": ["a"], "allowed_gids": [70001],
        "args": {}, "labadm": {"70001": 90001}, "lab_names": {"70001": "lab-a"}});
    assert!(matches!(
        fsops::parse_payload("nfs.fixperm", &fx, None).unwrap().op,
        NfsOp::Fixperm { .. }
    ));
    let take = serde_json::json!({"rel_root": "/srv/lab", "rel_paths": ["a"], "allowed_gids": [70001], "args": {"uid": 70005}});
    assert!(matches!(
        fsops::parse_payload("nfs.takeover", &take, None)
            .unwrap()
            .op,
        NfsOp::Takeover { uid: 70005 }
    ));
    assert!(fsops::parse_payload("nfs.chmod", &serde_json::json!({"rel_root": "/", "rel_paths": ["a"], "allowed_gids": [], "args": {"mode": "700"}}), None).is_err());
}
