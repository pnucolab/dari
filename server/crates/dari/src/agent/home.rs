//! Home directories without any shell. All traversal of user-controlled trees is fd-relative
//! (`openat`/`fchownat` with `O_NOFOLLOW`), so planted symlinks are never followed.

use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow, bail};
use rustix::fs::{
    AtFlags, Dir, FileType, Gid, Mode, OFlags, RenameFlags, Uid, chownat, fchmod, fchown, mkdirat, openat, renameat,
    renameat_with, statat, symlinkat,
};
use rustix::io::Errno;

use crate::validate::is_valid_username;

const MAX_DEPTH: usize = 256;

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    Ok(openat(rustix::fs::CWD, path, dir_flags(), Mode::empty())?)
}

fn open_subdir<P: rustix::path::Arg>(dir: BorrowedFd<'_>, name: P) -> io::Result<OwnedFd> {
    Ok(openat(dir, name, dir_flags(), Mode::empty())?)
}

/// Make a directory inaccessible to its (former) owner while we work on it.
fn lock_dir(fd: BorrowedFd<'_>) -> io::Result<()> {
    match fchown(fd, Some(Uid::ROOT), Some(Gid::ROOT)) {
        // only possible when not running as root (tests)
        Ok(()) | Err(Errno::PERM) => {}
        Err(e) => return Err(e.into()),
    }
    Ok(fchmod(fd, Mode::from_raw_mode(0o700))?)
}

fn ids(uid: u32, gid: u32) -> (Option<Uid>, Option<Gid>) {
    (Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
}

fn check_name(username: &str) -> anyhow::Result<()> {
    if !is_valid_username(username) {
        bail!("refusing invalid user name");
    }
    Ok(())
}

/// Recursively `lchown` everything below `dir` (not `dir` itself), never following symlinks.
pub fn chown_tree(dir: BorrowedFd<'_>, uid: u32, gid: u32, depth: usize) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other("directory tree too deep"));
    }
    let (u, g) = ids(uid, gid);
    let entries = Dir::read_from(dir)?;
    for entry in entries {
        let entry = entry?;
        let name: &CStr = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        match chownat(dir, name, u, g, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        let is_dir = match entry.file_type() {
            FileType::Directory => true,
            FileType::Unknown => statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
                .map(|st| FileType::from_raw_mode(st.st_mode) == FileType::Directory)
                .unwrap_or(false),
            _ => false,
        };
        if is_dir {
            match openat(dir, name, dir_flags(), Mode::empty()) {
                Ok(sub) => chown_tree(sub.as_fd(), uid, gid, depth + 1)?,
                // swapped for a symlink / removed meanwhile: skip, never follow
                Err(Errno::LOOP) | Err(Errno::NOTDIR) | Err(Errno::NOENT) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

/// Copy /etc/skel (root-owned, trusted) into `dst` without following symlinks.
fn copy_skel(src: &Path, dst: BorrowedFd<'_>, depth: usize) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other("skel tree too deep"));
    }
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let meta = std::fs::symlink_metadata(entry.path())?;
        let mode = Mode::from_raw_mode(meta.mode() & 0o777);
        let ft = meta.file_type();
        if ft.is_dir() {
            mkdirat(dst, name.as_os_str(), Mode::from_raw_mode(0o700))?;
            let sub = open_subdir(dst, name.as_os_str())?;
            copy_skel(&entry.path(), sub.as_fd(), depth + 1)?;
            fchmod(&sub, mode)?;
        } else if ft.is_file() {
            let mut input = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc_o_nofollow())
                .open(entry.path())?;
            let out = openat(
                dst,
                name.as_os_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )?;
            let mut out = File::from(out);
            io::copy(&mut input, &mut out)?;
            fchmod(&out, mode)?;
        } else if ft.is_symlink() {
            let target = std::fs::read_link(entry.path())?;
            symlinkat(target.as_os_str(), dst, name.as_os_str())?;
        }
        // devices, fifos, sockets: skipped
    }
    Ok(())
}

fn libc_o_nofollow() -> i32 {
    OFlags::NOFOLLOW.bits() as i32
}

fn rename_noreplace(
    from_dir: BorrowedFd<'_>,
    from: &OsStr,
    to_dir: BorrowedFd<'_>,
    to: &OsStr,
) -> io::Result<()> {
    match renameat_with(from_dir, from, to_dir, to, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(()),
        // filesystems without RENAME_NOREPLACE (e.g. NFS): check, then plain rename
        Err(Errno::INVAL) | Err(Errno::NOSYS) => {
            if statat(to_dir, to, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists));
            }
            Ok(renameat(from_dir, from, to_dir, to)?)
        }
        Err(e) => Err(e.into()),
    }
}

pub struct Homes {
    pub root: PathBuf,
    pub skel: PathBuf,
    pub archive: PathBuf,
}

/// Logged / attached when the home directory file system cannot hold DARI's uids (≥ 70000).
pub const UID_MAP_HINT: &str = "HOME_ROOT cannot hold uids >= 70000 — unprivileged container without a wide uid map? \
Configure a dari-home storage server or extend the idmap";

/// Test uid/gid of the preflight (the lowest uid DARI assigns).
pub const PREFLIGHT_ID: u32 = 70000;

/// EINVAL (uid not mapped in this user namespace) or EPERM anywhere in the error chain.
pub fn is_uid_map_error(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<Errno>().is_some_and(|en| matches!(*en, Errno::INVAL | Errno::PERM))
            || c.downcast_ref::<io::Error>().is_some_and(|io| {
                io.raw_os_error().is_some_and(|n| n == Errno::INVAL.raw_os_error() || n == Errno::PERM.raw_os_error())
            })
    })
}

impl Homes {
    /// Preflight: can a file under HOME_ROOT be owned by uid/gid 70000? (Fails with EINVAL in an
    /// unprivileged container whose uid map ends at 65535.)
    pub fn check_uid_range(&self) -> anyhow::Result<()> {
        let root = open_dir(&self.root).with_context(|| format!("opening {}", self.root.display()))?;
        let name = format!(".dari-uidcheck-{}", std::process::id());
        let _ = rustix::fs::unlinkat(&root, name.as_str(), AtFlags::empty());
        let fd = openat(
            &root,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .with_context(|| format!("creating a test file in {}", self.root.display()))?;
        let (u, g) = ids(PREFLIGHT_ID, PREFLIGHT_ID);
        let r = fchown(&fd, u, g);
        drop(fd);
        let _ = rustix::fs::unlinkat(&root, name.as_str(), AtFlags::empty());
        r.map_err(|e| anyhow::Error::new(io::Error::from(e)).context(format!("chown to {PREFLIGHT_ID}:{PREFLIGHT_ID}")))
    }

    /// Create the home from skel (owner uid:gid, 0750) or, if it exists, fix its ownership.
    pub fn provision(&self, username: &str, uid: u32, gid: u32) -> anyhow::Result<()> {
        check_name(username)?;
        if uid == 0 || gid == 0 {
            bail!("refusing uid/gid 0");
        }
        let root = open_dir(&self.root).with_context(|| format!("opening {}", self.root.display()))?;
        match statat(&root, username, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                    bail!("home of {username} exists but is not a directory");
                }
                if st.st_uid != uid || st.st_gid != gid {
                    let home = open_subdir(root.as_fd(), username)?;
                    // lock the tree while re-owning it
                    lock_dir(home.as_fd())?;
                    chown_tree(home.as_fd(), uid, gid, 0)?;
                    let (u, g) = ids(uid, gid);
                    fchown(&home, u, g)?;
                    fchmod(&home, Mode::from_raw_mode(0o750))?;
                    tracing::info!("re-owned home of {username} to {uid}:{gid}");
                }
                Ok(())
            }
            Err(Errno::NOENT) => {
                let tmp = format!(".provision-{username}");
                let tmp_path = self.root.join(&tmp);
                if std::fs::symlink_metadata(&tmp_path).is_ok() {
                    std::fs::remove_dir_all(&tmp_path)?;
                }
                mkdirat(&root, tmp.as_str(), Mode::from_raw_mode(0o700))?;
                let home = open_subdir(root.as_fd(), tmp.as_str())?;
                if self.skel.is_dir() {
                    copy_skel(&self.skel, home.as_fd(), 0).context("copying skel")?;
                } else {
                    tracing::warn!("skel directory {} missing; creating an empty home", self.skel.display());
                }
                chown_tree(home.as_fd(), uid, gid, 0)?;
                let (u, g) = ids(uid, gid);
                fchown(&home, u, g)?;
                fchmod(&home, Mode::from_raw_mode(0o750))?;
                rename_noreplace(root.as_fd(), OsStr::new(&tmp), root.as_fd(), OsStr::new(username))
                    .with_context(|| format!("moving new home of {username} into place"))?;
                tracing::info!("provisioned home of {username}");
                Ok(())
            }
            Err(e) => Err(anyhow!(io::Error::from(e))),
        }
    }

    pub fn rename(&self, old: &str, new: &str) -> anyhow::Result<()> {
        check_name(old)?;
        check_name(new)?;
        let root = open_dir(&self.root)?;
        match statat(&root, old, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(io::Error::from(e).into()),
            Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::Directory => {
                bail!("home of {old} is not a directory")
            }
            Ok(_) => {}
        }
        rename_noreplace(root.as_fd(), OsStr::new(old), root.as_fd(), OsStr::new(new))
            .with_context(|| format!("renaming home {old} -> {new}"))?;
        tracing::info!("renamed home {old} -> {new}");
        Ok(())
    }

    /// Move `to`'s home into `from`'s home as `<to>-backup`, owned by from's uid:gid.
    pub fn transfer(&self, from: &str, to: &str, uid: u32, gid: u32) -> anyhow::Result<()> {
        check_name(from)?;
        check_name(to)?;
        let root = open_dir(&self.root)?;
        let to_home = match open_subdir(root.as_fd(), to) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).context("opening home to transfer"),
        };
        // lock the old tree
        lock_dir(to_home.as_fd())?;
        drop(to_home);
        self.provision(from, uid, gid)?;
        let from_home = open_subdir(root.as_fd(), from)?;
        let backup = format!("{to}-backup");
        rename_noreplace(root.as_fd(), OsStr::new(to), from_home.as_fd(), OsStr::new(&backup))
            .with_context(|| format!("moving home of {to} into {from}/{backup}"))?;
        let b = open_subdir(from_home.as_fd(), backup.as_str())?;
        chown_tree(b.as_fd(), uid, gid, 0)?;
        let (u, g) = ids(uid, gid);
        fchown(&b, u, g)?;
        fchmod(&b, Mode::from_raw_mode(0o750))?;
        tracing::info!("transferred home of {to} into {from}/{backup}");
        Ok(())
    }

    /// Archive the home to `<archive>/<user>[-<ts>].tar.gz` and delete it.
    pub fn archive_remove(&self, username: &str) -> anyhow::Result<()> {
        check_name(username)?;
        let path = self.root.join(username);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if !meta.is_dir() {
            bail!("home of {username} is not a directory");
        }
        // lock against concurrent modification by the (deactivated) user
        let home = open_dir(&path)?;
        lock_dir(home.as_fd())?;
        drop(home);

        std::fs::create_dir_all(&self.archive)?;
        let mut name = format!("{username}.tar.gz");
        if self.archive.join(&name).exists() {
            name = format!("{username}-{}.tar.gz", chrono::Utc::now().format("%Y%m%d%H%M%S"));
        }
        let partial = self.archive.join(format!(".{name}.partial"));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc_o_nofollow())
            .open(&partial)
            .context("creating archive")?;
        let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut tar = tar::Builder::new(enc);
        tar.follow_symlinks(false);
        tar.append_dir_all(username, &path).context("archiving home")?;
        let enc = tar.into_inner()?;
        let file = enc.finish()?;
        file.sync_all()?;
        std::fs::rename(&partial, self.archive.join(&name))?;
        std::fs::remove_dir_all(&path).context("removing home")?;
        tracing::info!("archived home of {username} to {name} and removed it");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("dari-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn uid_range_preflight() {
        let base = tmpdir("uidcheck");
        let root = base.join("home");
        std::fs::create_dir_all(&root).unwrap();
        let homes = Homes { root: root.clone(), skel: base.join("skel"), archive: base.join("archive") };
        let r = homes.check_uid_range();
        if rustix::process::getuid().as_raw() == 0 {
            // root with a full uid map (CI container): must work and leave nothing behind
            r.unwrap();
        } else {
            // unprivileged: EPERM, recognised as the uid-map problem
            let e = r.unwrap_err();
            assert!(is_uid_map_error(&e), "{e:#}");
        }
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        assert!(!is_uid_map_error(&anyhow!("other")));
        assert!(is_uid_map_error(&anyhow::Error::new(io::Error::from(Errno::INVAL)).context("x")));
    }

    #[test]
    fn provision_copies_skel_without_following_symlinks() {
        let base = tmpdir("prov");
        let root = base.join("home");
        let skel = base.join("skel");
        std::fs::create_dir_all(skel.join("sub")).unwrap();
        std::fs::write(skel.join(".bashrc"), "x").unwrap();
        std::fs::write(skel.join("sub/f"), "y").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", skel.join("link")).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        let homes = Homes { root: root.clone(), skel, archive: base.join("archive") };
        let me_uid = rustix::process::getuid().as_raw();
        let me_gid = rustix::process::getgid().as_raw();
        if me_uid == 0 {
            return; // chown semantics differ as root; covered in containers
        }
        homes.provision("alice", me_uid, me_gid).unwrap();
        assert_eq!(std::fs::read_to_string(root.join("alice/.bashrc")).unwrap(), "x");
        assert_eq!(std::fs::read_to_string(root.join("alice/sub/f")).unwrap(), "y");
        assert!(std::fs::symlink_metadata(root.join("alice/link")).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::metadata(root.join("alice")).unwrap().mode() & 0o777, 0o750);
        // idempotent
        homes.provision("alice", me_uid, me_gid).unwrap();
        assert!(homes.provision("../etc", me_uid, me_gid).is_err());
        homes.rename("alice", "alice2").unwrap();
        assert!(root.join("alice2/.bashrc").exists());
        homes.archive_remove("alice2").unwrap();
        assert!(!root.join("alice2").exists());
        assert!(base.join("archive/alice2.tar.gz").exists());
        let _ = std::fs::remove_dir_all(&base);
    }
}
