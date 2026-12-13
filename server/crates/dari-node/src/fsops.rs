//! Storage-side executor of the `nfs.*` node ops (nfssudo).
//!
//! Safety rules: the export root is opened `O_PATH|O_DIRECTORY|O_NOFOLLOW`; every target is
//! resolved with `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV)`;
//! recursion only uses directory fds (`openat(O_NOFOLLOW)` + getdents) and never crosses `st_dev`;
//! symlinks are never followed nor changed (counted as skipped; `rm` unlinks them, which does not
//! follow them); an entry is only touched when its group (fstat on the opened fd) is one of the
//! allowed lab gids. Ownership changes use `fchownat(fd, "", AT_EMPTY_PATH)`, mode and ACL
//! changes go through `/proc/self/fd/<n>` of the `O_PATH` fd (the magic link resolves to exactly
//! the opened inode).

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;

use rustix::fs::{
    AtFlags, Dir, FileType, Gid, Mode, OFlags, ResolveFlags, Stat, Uid, XattrFlags, chownat, fstat,
    openat, openat2, statat, unlinkat,
};
use rustix::io::Errno;
use serde_json::{Value, json};

use crate::acl::{self, Acl};
use crate::mode::{self, ModeSpec};
use crate::paths;

/// DARI uids/gids start at 70000; anything lower is a local system id and never acted upon.
pub const MIN_DARI_ID: u32 = 70000;
const MAX_DEPTH: usize = 256;
const MAX_ERRORS: usize = 50;
const MAX_PATHS: usize = 1024;

#[derive(Debug, Clone)]
pub enum NfsOp {
    /// chown to `uid` (and `gid` if set); only when `uid` is a member of the entry's lab
    Chown {
        uid: u32,
        gid: Option<u32>,
        targets: HashMap<u32, HashSet<u32>>,
    },
    Chgrp {
        gid: u32,
    },
    Chmod(ModeSpec),
    Rm,
    /// chown to the caller (no membership requirement)
    Takeover {
        uid: u32,
    },
    /// lab gid -> labadm gid
    Fixperm {
        labadm: HashMap<u32, u32>,
    },
}

#[derive(Debug, Clone)]
pub struct NfsJob {
    pub op: NfsOp,
    pub recursive: bool,
    pub root: PathBuf,
    pub rel_paths: Vec<String>,
    pub allowed_gids: HashSet<u32>,
    /// the DARI home root on this node: `<home_root>/<user>` is never removed
    pub home_root: Option<String>,
    /// lowest gid ever acted upon (MIN_DARI_ID; lower only in tests)
    pub min_gid: u32,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub changed: u64,
    pub skipped: u64,
    pub error_count: u64,
    pub errors: Vec<(String, String)>,
}

impl Outcome {
    pub fn error(&mut self, path: &str, e: impl ToString) {
        self.error_count += 1;
        if self.errors.len() < MAX_ERRORS {
            self.errors.push((path.to_string(), e.to_string()));
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "changed": self.changed,
            "skipped": self.skipped,
            "error_count": self.error_count,
            "errors": self.errors.iter().map(|(p, e)| json!({"path": p, "error": e})).collect::<Vec<_>>(),
        })
    }
}

fn u32_field(v: &Value, k: &str) -> Result<Option<u32>, String> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(x) => x
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| format!("invalid {k}")),
    }
}

fn dari_id(n: u32, what: &str) -> Result<u32, String> {
    if n < MIN_DARI_ID {
        return Err(format!("refusing {what} {n} (below {MIN_DARI_ID})"));
    }
    Ok(n)
}

fn gid_map<T>(
    v: Option<&Value>,
    f: impl Fn(&Value) -> Option<T>,
) -> Result<HashMap<u32, T>, String> {
    let mut out = HashMap::new();
    let Some(Value::Object(m)) = v else {
        return Ok(out);
    };
    for (k, val) in m {
        let gid: u32 = k.parse().map_err(|_| "invalid gid key".to_string())?;
        out.insert(
            gid,
            f(val).ok_or_else(|| "invalid gid map value".to_string())?,
        );
    }
    Ok(out)
}

/// Build a job from a node op (`kind` = `nfs.<op>`, payload as sent by DARI).
pub fn parse_payload(kind: &str, p: &Value, home_root: Option<String>) -> Result<NfsJob, String> {
    let op_name = kind.strip_prefix("nfs.").ok_or("not an nfs op")?;
    let root = p
        .get("rel_root")
        .and_then(Value::as_str)
        .ok_or("missing rel_root")?;
    if !paths::valid_root(root) {
        return Err("invalid rel_root".into());
    }
    let rel_paths: Vec<String> = p
        .get("rel_paths")
        .and_then(Value::as_array)
        .ok_or("missing rel_paths")?
        .iter()
        .map(|v| v.as_str().map(str::to_string).ok_or("invalid rel_paths"))
        .collect::<Result<_, _>>()?;
    if rel_paths.is_empty() || rel_paths.len() > MAX_PATHS {
        return Err("invalid number of paths".into());
    }
    for r in &rel_paths {
        paths::rel_components(r).map_err(|e| format!("invalid path {r:?}: {e}"))?;
    }
    // only DARI lab gids; anything below 70000 is dropped
    let allowed_gids: HashSet<u32> = p
        .get("allowed_gids")
        .and_then(Value::as_array)
        .ok_or("missing allowed_gids")?
        .iter()
        .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
        .filter(|g| *g >= MIN_DARI_ID)
        .collect();
    let recursive = p.get("recursive").and_then(Value::as_bool).unwrap_or(false);
    let args = p.get("args").cloned().unwrap_or(Value::Null);
    let op = match op_name {
        "chown" => {
            let uid = dari_id(u32_field(&args, "uid")?.ok_or("missing uid")?, "uid")?;
            let gid = u32_field(&args, "gid")?
                .map(|g| dari_id(g, "gid"))
                .transpose()?;
            let t = args.get("chown_targets").or_else(|| p.get("chown_targets"));
            let targets = gid_map(t, |v| {
                v.as_array().map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_u64().and_then(|n| u32::try_from(n).ok()))
                        .collect()
                })
            })?;
            NfsOp::Chown { uid, gid, targets }
        }
        "chgrp" => NfsOp::Chgrp {
            gid: dari_id(u32_field(&args, "gid")?.ok_or("missing gid")?, "gid")?,
        },
        "chmod" => {
            let m = args
                .get("mode")
                .and_then(Value::as_str)
                .ok_or("missing mode")?;
            NfsOp::Chmod(mode::parse(m).map_err(str::to_string)?)
        }
        "rm" => NfsOp::Rm,
        "takeover" => {
            let uid = u32_field(&args, "uid")?
                .or(u32_field(p, "caller_uid")?)
                .ok_or("missing uid")?;
            NfsOp::Takeover {
                uid: dari_id(uid, "uid")?,
            }
        }
        "fixperm" => {
            let m = p.get("labadm").or_else(|| args.get("labadm"));
            let labadm = gid_map(m, |v| v.as_u64().and_then(|n| u32::try_from(n).ok()))?;
            if labadm.values().any(|g| *g < MIN_DARI_ID) {
                return Err("invalid labadm gid".into());
            }
            NfsOp::Fixperm { labadm }
        }
        other => return Err(format!("unsupported nfs op {other:?}")),
    };
    Ok(NfsJob {
        op,
        recursive,
        root: PathBuf::from(root),
        rel_paths,
        allowed_gids,
        home_root,
        min_gid: MIN_DARI_ID,
    })
}

fn resolve_flags() -> ResolveFlags {
    ResolveFlags::BENEATH
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS
        | ResolveFlags::NO_XDEV
}

fn proc_path(fd: BorrowedFd<'_>) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

fn errno_text(e: Errno) -> String {
    std::io::Error::from(e).to_string()
}

fn get_xattr(fd: BorrowedFd<'_>, name: &str) -> Result<Option<Vec<u8>>, String> {
    let p = proc_path(fd);
    let mut buf = vec![0u8; 4096];
    loop {
        match rustix::fs::getxattr(p.as_str(), name, &mut buf[..]) {
            Ok(n) => {
                buf.truncate(n);
                return Ok(Some(buf));
            }
            Err(Errno::NODATA) => return Ok(None),
            Err(Errno::RANGE) if buf.len() < 1 << 20 => buf.resize(buf.len() * 4, 0),
            Err(e) => return Err(format!("reading {name}: {}", errno_text(e))),
        }
    }
}

fn set_xattr(fd: BorrowedFd<'_>, name: &str, value: &[u8]) -> Result<(), String> {
    rustix::fs::setxattr(proc_path(fd).as_str(), name, value, XattrFlags::empty())
        .map_err(|e| format!("setting {name}: {}", errno_text(e)))
}

fn chmod_fd(fd: BorrowedFd<'_>, mode: u32) -> Result<(), String> {
    rustix::fs::chmod(proc_path(fd).as_str(), Mode::from_raw_mode(mode)).map_err(errno_text)
}

fn chown_fd(fd: BorrowedFd<'_>, uid: Option<u32>, gid: Option<u32>) -> Result<(), String> {
    chownat(
        fd,
        c"",
        uid.map(Uid::from_raw),
        gid.map(Gid::from_raw),
        AtFlags::EMPTY_PATH,
    )
    .map_err(errno_text)
}

fn join(base: &str, name: &str) -> String {
    if base.is_empty() || base == "." {
        name.to_string()
    } else {
        format!("{base}/{name}")
    }
}

struct Exec<'a> {
    job: &'a NfsJob,
    root_dev: u64,
    out: Outcome,
}

impl Exec<'_> {
    fn allowed(&self, gid: u32) -> bool {
        gid >= self.job.min_gid && self.job.allowed_gids.contains(&gid)
    }

    /// Apply the op to one opened (`O_PATH`) entry. Ok(true) = changed.
    fn apply(&self, fd: BorrowedFd<'_>, st: &Stat, is_dir: bool) -> Result<bool, String> {
        let (uid, gid, mode) = (st.st_uid, st.st_gid, st.st_mode & 0o7777);
        match &self.job.op {
            NfsOp::Chown {
                uid: to,
                gid: to_gid,
                targets,
            } => {
                if !targets.get(&gid).is_some_and(|s| s.contains(to)) {
                    return Err(format!(
                        "uid {to} is not a member of the entry's lab (gid {gid})"
                    ));
                }
                let ng = to_gid.unwrap_or(gid);
                if !self.allowed(ng) {
                    return Err(format!("group {ng} is not one of your labs"));
                }
                if uid == *to && gid == ng {
                    return Ok(false);
                }
                chown_fd(fd, Some(*to), Some(ng))?;
                Ok(true)
            }
            NfsOp::Chgrp { gid: to } => {
                if !self.allowed(*to) {
                    return Err(format!("group {to} is not one of your labs"));
                }
                if gid == *to {
                    return Ok(false);
                }
                chown_fd(fd, None, Some(*to))?;
                Ok(true)
            }
            NfsOp::Takeover { uid: to } => {
                if uid == *to {
                    return Ok(false);
                }
                chown_fd(fd, Some(*to), None)?;
                Ok(true)
            }
            NfsOp::Chmod(spec) => {
                let new = mode::apply(spec, mode, is_dir);
                if new == mode {
                    return Ok(false);
                }
                chmod_fd(fd, new)?;
                Ok(true)
            }
            NfsOp::Fixperm { labadm } => {
                let adm = *labadm
                    .get(&gid)
                    .ok_or_else(|| format!("no lab admin group known for gid {gid}"))?;
                let mut changed = false;
                let mut mode = mode;
                if is_dir && mode & 0o2000 == 0 {
                    mode |= 0o2000;
                    chmod_fd(fd, mode & !0o5000)?;
                    changed = true;
                }
                let old = get_xattr(fd, acl::XATTR_ACCESS)?;
                let mut access = match &old {
                    Some(b) => Acl::decode(b)?,
                    None => Acl::from_mode(mode),
                };
                access.set_group(adm, acl::lab_perm(mode, is_dir));
                access.recompute_mask();
                let enc = access.encode();
                if old.as_deref() != Some(&enc[..]) {
                    set_xattr(fd, acl::XATTR_ACCESS, &enc)?;
                    changed = true;
                }
                if is_dir {
                    let old = get_xattr(fd, acl::XATTR_DEFAULT)?;
                    let mut def = match &old {
                        Some(b) => Acl::decode(b)?,
                        None => access.base(),
                    };
                    def.set_group(gid, 7);
                    def.set_group(adm, 7);
                    def.set_mask(7);
                    let enc = def.encode();
                    if old.as_deref() != Some(&enc[..]) {
                        set_xattr(fd, acl::XATTR_DEFAULT, &enc)?;
                        changed = true;
                    }
                }
                Ok(changed)
            }
            NfsOp::Rm => Err("internal: rm is handled separately".into()),
        }
    }

    fn act(&mut self, fd: BorrowedFd<'_>, st: &Stat, path: &str) {
        let ft = FileType::from_raw_mode(st.st_mode);
        if ft == FileType::Symlink || !self.allowed(st.st_gid) {
            self.out.skipped += 1;
            return;
        }
        match self.apply(fd, st, ft == FileType::Directory) {
            Ok(true) => self.out.changed += 1,
            Ok(false) => {}
            Err(e) => self.out.error(path, e),
        }
    }

    /// Pre-order walk below the directory `dir` (an `O_PATH` fd is fine).
    fn walk(&mut self, dir: BorrowedFd<'_>, path: &str, depth: usize) {
        if depth >= MAX_DEPTH {
            self.out.error(path, "directory tree too deep");
            return;
        }
        let rd = match openat(
            dir,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(e) => return self.out.error(path, errno_text(e)),
        };
        let entries = match Dir::new(rd) {
            Ok(d) => d,
            Err(e) => return self.out.error(path, errno_text(e)),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    self.out.error(path, errno_text(e));
                    break;
                }
            };
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            let child_path = join(path, &name.to_string_lossy());
            let child = match openat(
                dir,
                name,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => continue,
                Err(e) => {
                    self.out.error(&child_path, errno_text(e));
                    continue;
                }
            };
            let st = match fstat(&child) {
                Ok(st) => st,
                Err(e) => {
                    self.out.error(&child_path, errno_text(e));
                    continue;
                }
            };
            let is_dir = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
            if is_dir && st.st_dev != self.root_dev {
                // a mount point: never cross into another file system
                self.out.skipped += 1;
                continue;
            }
            self.act(child.as_fd(), &st, &child_path);
            if is_dir {
                self.walk(child.as_fd(), &child_path, depth + 1);
            }
        }
    }

    fn run_one(&mut self, root: BorrowedFd<'_>, rel: &str) {
        let target = match openat2(
            root,
            rel,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            resolve_flags(),
        ) {
            Ok(fd) => fd,
            // a symlink somewhere on the way (or at the end): never followed
            Err(Errno::LOOP) => {
                self.out.skipped += 1;
                return;
            }
            Err(Errno::XDEV) => return self.out.error(rel, "path crosses a mount point"),
            Err(e) => return self.out.error(rel, errno_text(e)),
        };
        let st = match fstat(&target) {
            Ok(st) => st,
            Err(e) => return self.out.error(rel, errno_text(e)),
        };
        self.act(target.as_fd(), &st, rel);
        let is_dir = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
        let recursive = self.job.recursive || matches!(self.job.op, NfsOp::Fixperm { .. });
        if is_dir && recursive {
            self.walk(target.as_fd(), rel, 0);
        }
    }

    fn rm_top(&mut self, root: BorrowedFd<'_>, rel: &str) {
        let comps = match paths::rel_components(rel) {
            Ok(c) => c,
            Err(e) => return self.out.error(rel, e),
        };
        let Some((name, parent)) = comps.split_last() else {
            return self.out.error(rel, "refusing to remove the export root");
        };
        let root_str = self.job.root.to_string_lossy();
        if parent.is_empty() && self.job.home_root.as_deref() == Some(&*root_str) {
            return self.out.error(rel, "refusing to remove a home directory");
        }
        let parent_rel = if parent.is_empty() {
            ".".to_string()
        } else {
            parent.join("/")
        };
        let pfd = match openat2(
            root,
            parent_rel.as_str(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            resolve_flags(),
        ) {
            Ok(fd) => fd,
            Err(Errno::LOOP) => {
                self.out.skipped += 1;
                return;
            }
            Err(e) => return self.out.error(rel, errno_text(e)),
        };
        let Ok(cname) = CString::new(*name) else {
            return self.out.error(rel, "invalid name");
        };
        self.rm_entry(pfd.as_fd(), &cname, rel, 0, true);
    }

    fn rm_entry(
        &mut self,
        parent: BorrowedFd<'_>,
        name: &CStr,
        path: &str,
        depth: usize,
        top: bool,
    ) {
        let st = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) if !top => return,
            Err(e) => return self.out.error(path, errno_text(e)),
        };
        let allowed = self.allowed(st.st_gid);
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            if !allowed {
                self.out.skipped += 1;
                return;
            }
            match unlinkat(parent, name, AtFlags::empty()) {
                Ok(()) => self.out.changed += 1,
                Err(Errno::NOENT) if !top => {}
                Err(e) => self.out.error(path, errno_text(e)),
            }
            return;
        }
        if !self.job.recursive {
            return self.out.error(path, "is a directory (use rm -r)");
        }
        if st.st_dev != self.root_dev {
            self.out.skipped += 1;
            return;
        }
        if depth >= MAX_DEPTH {
            return self.out.error(path, "directory tree too deep");
        }
        let sub: OwnedFd = match openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(e) => return self.out.error(path, errno_text(e)),
        };
        match fstat(&sub) {
            Ok(s) if s.st_dev == st.st_dev && s.st_ino == st.st_ino => {}
            Ok(_) => return self.out.error(path, "changed during the operation"),
            Err(e) => return self.out.error(path, errno_text(e)),
        }
        let mut names = Vec::new();
        match Dir::read_from(&sub) {
            Ok(dir) => {
                for e in dir {
                    match e {
                        Ok(e) => {
                            let n = e.file_name();
                            if n != c"." && n != c".." {
                                names.push(n.to_owned());
                            }
                        }
                        Err(e) => {
                            self.out.error(path, errno_text(e));
                            return;
                        }
                    }
                }
            }
            Err(e) => return self.out.error(path, errno_text(e)),
        }
        for n in names {
            let child_path = join(path, &n.to_string_lossy());
            self.rm_entry(sub.as_fd(), &n, &child_path, depth + 1, false);
        }
        if !allowed {
            self.out.skipped += 1;
            return;
        }
        match unlinkat(parent, name, AtFlags::REMOVEDIR) {
            Ok(()) => self.out.changed += 1,
            // entries of other labs remain inside: the directory stays
            Err(Errno::NOTEMPTY) | Err(Errno::EXIST) => self.out.skipped += 1,
            Err(e) => self.out.error(path, errno_text(e)),
        }
    }
}

/// Run a job. Problems with single entries end up in the outcome; only a failure to open the
/// export root is returned as an error.
pub fn run(job: &NfsJob) -> Result<Outcome, String> {
    let root = openat(
        rustix::fs::CWD,
        job.root.as_path(),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        format!(
            "opening export root {}: {}",
            job.root.display(),
            errno_text(e)
        )
    })?;
    let root_dev = fstat(&root).map_err(errno_text)?.st_dev;
    let mut ex = Exec {
        job,
        root_dev,
        out: Outcome::default(),
    };
    for rel in &job.rel_paths {
        if matches!(job.op, NfsOp::Rm) {
            ex.rm_top(root.as_fd(), rel);
        } else {
            ex.run_one(root.as_fd(), rel);
        }
    }
    Ok(ex.out)
}
