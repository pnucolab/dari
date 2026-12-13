//! Home directory ops (`home.*`) on the DARI home storage node: the same semantics as the DARI
//! agent's `home.rs`, fd-based throughout (`openat`/`fchownat` with `O_NOFOLLOW`, archive and
//! removal walk directory fds and never cross a mount). Archives go to `<home_root>/.archive/`.

use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow, bail};
use rustix::fs::{
    AtFlags, Dir, FileType, Gid, Mode, OFlags, RenameFlags, Uid, chownat, fchmod, fchown, fstat,
    mkdirat, openat, readlinkat, renameat, renameat_with, statat, symlinkat, unlinkat,
};
use rustix::io::Errno;

use crate::fsops::MIN_DARI_ID;
use crate::paths::valid_username;

const MAX_DEPTH: usize = 256;
const ARCHIVE_DIR: &str = ".archive";

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    Ok(openat(rustix::fs::CWD, path, dir_flags(), Mode::empty())?)
}

fn open_subdir<P: rustix::path::Arg>(dir: BorrowedFd<'_>, name: P) -> io::Result<OwnedFd> {
    Ok(openat(dir, name, dir_flags(), Mode::empty())?)
}

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// Make a directory inaccessible to its (former) owner while we work on it.
fn lock_dir(fd: BorrowedFd<'_>) -> io::Result<()> {
    match fchown(fd, Some(Uid::ROOT), Some(Gid::ROOT)) {
        Ok(()) | Err(Errno::PERM) => {}
        Err(e) => return Err(e.into()),
    }
    Ok(fchmod(fd, Mode::from_raw_mode(0o700))?)
}

fn ids(uid: u32, gid: u32) -> (Option<Uid>, Option<Gid>) {
    (Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
}

fn check_name(username: &str) -> anyhow::Result<()> {
    if !valid_username(username) {
        bail!("refusing invalid user name");
    }
    Ok(())
}

fn check_ids(uid: u32, gid: u32) -> anyhow::Result<()> {
    // tests run unprivileged with the caller's own ids
    if is_root() && (uid < MIN_DARI_ID || gid < MIN_DARI_ID) {
        bail!("refusing uid/gid below {MIN_DARI_ID}");
    }
    if uid == 0 || gid == 0 {
        bail!("refusing uid/gid 0");
    }
    Ok(())
}

fn entries(dir: BorrowedFd<'_>) -> io::Result<Vec<CString>> {
    let rd = openat(
        dir,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut out = Vec::new();
    for e in Dir::new(rd)? {
        let e = e?;
        let n = e.file_name();
        if n != c"." && n != c".." {
            out.push(n.to_owned());
        }
    }
    Ok(out)
}

fn is_dir_at(dir: BorrowedFd<'_>, name: &CStr) -> io::Result<Option<rustix::fs::Stat>> {
    match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Directory => Ok(Some(st)),
        Ok(_) => Ok(None),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Recursively `lchown` everything below `dir` (not `dir` itself), never following symlinks
/// and never crossing into another file system.
pub fn chown_tree(dir: BorrowedFd<'_>, uid: u32, gid: u32, depth: usize) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other("directory tree too deep"));
    }
    let dev = fstat(dir)?.st_dev;
    let (u, g) = ids(uid, gid);
    for name in entries(dir)? {
        match chownat(dir, name.as_c_str(), u, g, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        if let Some(st) = is_dir_at(dir, &name)? {
            if st.st_dev != dev {
                continue;
            }
            match open_subdir(dir, name.as_c_str()) {
                Ok(sub) => chown_tree(sub.as_fd(), uid, gid, depth + 1)?,
                // swapped for a symlink / removed meanwhile: skip, never follow
                Err(e)
                    if e.raw_os_error() == Some(Errno::LOOP.raw_os_error())
                        || e.kind() == io::ErrorKind::NotFound
                        || e.kind() == io::ErrorKind::NotADirectory => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

/// Remove everything below `dir` (post-order), then nothing else; never crosses a mount.
fn remove_tree(dir: BorrowedFd<'_>, depth: usize) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other("directory tree too deep"));
    }
    let dev = fstat(dir)?.st_dev;
    for name in entries(dir)? {
        if let Some(st) = is_dir_at(dir, &name)? {
            if st.st_dev != dev {
                return Err(io::Error::other(format!(
                    "{} is a mount point",
                    name.to_string_lossy()
                )));
            }
            let sub = open_subdir(dir, name.as_c_str())?;
            remove_tree(sub.as_fd(), depth + 1)?;
            drop(sub);
            unlinkat(dir, name.as_c_str(), AtFlags::REMOVEDIR)?;
        } else {
            match unlinkat(dir, name.as_c_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

/// Copy /etc/skel (root-owned, trusted) into `dst` without following symlinks.
fn copy_skel(src: &Path, dst: BorrowedFd<'_>, depth: usize) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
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
            let input = openat(
                rustix::fs::CWD,
                entry.path().as_path(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let out = openat(
                dst,
                name.as_os_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )?;
            let mut out = File::from(out);
            io::copy(&mut File::from(input), &mut out)?;
            fchmod(&out, mode)?;
        } else if ft.is_symlink() {
            let target = std::fs::read_link(entry.path())?;
            symlinkat(target.as_os_str(), dst, name.as_os_str())?;
        }
    }
    Ok(())
}

fn rename_noreplace(
    from_dir: BorrowedFd<'_>,
    from: &OsStr,
    to_dir: BorrowedFd<'_>,
    to: &OsStr,
) -> io::Result<()> {
    match renameat_with(from_dir, from, to_dir, to, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(()),
        Err(Errno::INVAL) | Err(Errno::NOSYS) => {
            if statat(to_dir, to, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists));
            }
            Ok(renameat(from_dir, from, to_dir, to)?)
        }
        Err(e) => Err(e.into()),
    }
}

/// Append the tree below `dir` to `tar` under `prefix`, fd-based (no path traversal).
fn tar_tree<W: io::Write>(
    tar: &mut tar::Builder<W>,
    dir: BorrowedFd<'_>,
    prefix: &Path,
    depth: usize,
) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other("directory tree too deep"));
    }
    let dev = fstat(dir)?.st_dev;
    for name in entries(dir)? {
        let st = match statat(dir, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => continue,
            Err(e) => return Err(e.into()),
        };
        let path = prefix.join(OsStr::from_bytes(name.to_bytes()));
        let mut h = tar::Header::new_gnu();
        h.set_mode(st.st_mode & 0o7777);
        h.set_uid(u64::from(st.st_uid));
        h.set_gid(u64::from(st.st_gid));
        h.set_mtime(u64::try_from(st.st_mtime).unwrap_or(0));
        match FileType::from_raw_mode(st.st_mode) {
            FileType::Directory => {
                if st.st_dev != dev {
                    continue;
                }
                h.set_entry_type(tar::EntryType::Directory);
                h.set_size(0);
                tar.append_data(&mut h, &path, io::empty())?;
                let sub = open_subdir(dir, name.as_c_str())?;
                tar_tree(tar, sub.as_fd(), &path, depth + 1)?;
            }
            FileType::RegularFile => {
                let fd = openat(
                    dir,
                    name.as_c_str(),
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )?;
                let fst = fstat(&fd)?;
                if FileType::from_raw_mode(fst.st_mode) != FileType::RegularFile {
                    continue;
                }
                let size = u64::try_from(fst.st_size).unwrap_or(0);
                h.set_entry_type(tar::EntryType::Regular);
                h.set_size(size);
                // exactly `size` bytes even if the file changes meanwhile
                let reader = File::from(fd).take(size).chain(io::repeat(0)).take(size);
                tar.append_data(&mut h, &path, reader)?;
            }
            FileType::Symlink => {
                let target = readlinkat(dir, name.as_c_str(), Vec::new())?;
                h.set_entry_type(tar::EntryType::Symlink);
                h.set_size(0);
                tar.append_link(&mut h, &path, OsStr::from_bytes(target.as_bytes()))?;
            }
            _ => {} // devices, fifos, sockets: skipped
        }
    }
    Ok(())
}

pub struct Homes {
    pub root: PathBuf,
    pub skel: PathBuf,
}

impl Homes {
    pub fn new(root: PathBuf) -> Self {
        Homes {
            root,
            skel: PathBuf::from("/etc/skel"),
        }
    }

    /// Create the home from skel (owner uid:gid, 0750) or, if it exists, fix its ownership.
    pub fn provision(&self, username: &str, uid: u32, gid: u32) -> anyhow::Result<bool> {
        check_name(username)?;
        check_ids(uid, gid)?;
        let root =
            open_dir(&self.root).with_context(|| format!("opening {}", self.root.display()))?;
        match statat(&root, username, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                    bail!("home of {username} exists but is not a directory");
                }
                if st.st_uid != uid || st.st_gid != gid {
                    let home = open_subdir(root.as_fd(), username)?;
                    lock_dir(home.as_fd())?;
                    chown_tree(home.as_fd(), uid, gid, 0)?;
                    let (u, g) = ids(uid, gid);
                    fchown(&home, u, g)?;
                    fchmod(&home, Mode::from_raw_mode(0o750))?;
                    tracing::info!("re-owned home of {username} to {uid}:{gid}");
                    return Ok(true);
                }
                Ok(false)
            }
            Err(Errno::NOENT) => {
                let tmp = format!(".provision-{username}");
                if let Some(_st) = is_dir_at(root.as_fd(), &CString::new(tmp.clone())?)? {
                    let t = open_subdir(root.as_fd(), tmp.as_str())?;
                    remove_tree(t.as_fd(), 0)?;
                    drop(t);
                    unlinkat(&root, tmp.as_str(), AtFlags::REMOVEDIR)?;
                } else {
                    match unlinkat(&root, tmp.as_str(), AtFlags::empty()) {
                        Ok(()) | Err(Errno::NOENT) => {}
                        Err(e) => return Err(io::Error::from(e).into()),
                    }
                }
                mkdirat(&root, tmp.as_str(), Mode::from_raw_mode(0o700))?;
                let home = open_subdir(root.as_fd(), tmp.as_str())?;
                if self.skel.is_dir() {
                    copy_skel(&self.skel, home.as_fd(), 0).context("copying skel")?;
                } else {
                    tracing::warn!(
                        "skel directory {} missing; creating an empty home",
                        self.skel.display()
                    );
                }
                chown_tree(home.as_fd(), uid, gid, 0)?;
                let (u, g) = ids(uid, gid);
                fchown(&home, u, g)?;
                fchmod(&home, Mode::from_raw_mode(0o750))?;
                rename_noreplace(
                    root.as_fd(),
                    OsStr::new(&tmp),
                    root.as_fd(),
                    OsStr::new(username),
                )
                .with_context(|| format!("moving new home of {username} into place"))?;
                tracing::info!("provisioned home of {username}");
                Ok(true)
            }
            Err(e) => Err(anyhow!(io::Error::from(e))),
        }
    }

    pub fn rename(&self, old: &str, new: &str) -> anyhow::Result<bool> {
        check_name(old)?;
        check_name(new)?;
        let root = open_dir(&self.root)?;
        match statat(&root, old, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => return Ok(false),
            Err(e) => return Err(io::Error::from(e).into()),
            Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::Directory => {
                bail!("home of {old} is not a directory")
            }
            Ok(_) => {}
        }
        rename_noreplace(root.as_fd(), OsStr::new(old), root.as_fd(), OsStr::new(new))
            .with_context(|| format!("renaming home {old} -> {new}"))?;
        tracing::info!("renamed home {old} -> {new}");
        Ok(true)
    }

    /// Move `to`'s home into `from`'s home as `<to>-backup`, owned by from's uid:gid.
    pub fn transfer(&self, from: &str, to: &str, uid: u32, gid: u32) -> anyhow::Result<bool> {
        check_name(from)?;
        check_name(to)?;
        check_ids(uid, gid)?;
        let root = open_dir(&self.root)?;
        let to_home = match open_subdir(root.as_fd(), to) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e).context("opening home to transfer"),
        };
        lock_dir(to_home.as_fd())?;
        drop(to_home);
        self.provision(from, uid, gid)?;
        let from_home = open_subdir(root.as_fd(), from)?;
        let backup = format!("{to}-backup");
        rename_noreplace(
            root.as_fd(),
            OsStr::new(to),
            from_home.as_fd(),
            OsStr::new(&backup),
        )
        .with_context(|| format!("moving home of {to} into {from}/{backup}"))?;
        let b = open_subdir(from_home.as_fd(), backup.as_str())?;
        chown_tree(b.as_fd(), uid, gid, 0)?;
        let (u, g) = ids(uid, gid);
        fchown(&b, u, g)?;
        fchmod(&b, Mode::from_raw_mode(0o750))?;
        tracing::info!("transferred home of {to} into {from}/{backup}");
        Ok(true)
    }

    /// Archive the home to `<root>/.archive/<user>[-<ts>].tar.gz` and delete it.
    pub fn archive_remove(&self, username: &str) -> anyhow::Result<bool> {
        check_name(username)?;
        let root = open_dir(&self.root)?;
        let home = match statat(&root, username, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => return Ok(false),
            Err(e) => return Err(io::Error::from(e).into()),
            Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::Directory => {
                bail!("home of {username} is not a directory")
            }
            Ok(_) => open_subdir(root.as_fd(), username)?,
        };
        lock_dir(home.as_fd())?;

        match mkdirat(&root, ARCHIVE_DIR, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(io::Error::from(e).into()),
        }
        let archive =
            open_subdir(root.as_fd(), ARCHIVE_DIR).context("opening the archive directory")?;
        lock_dir(archive.as_fd())?;
        let mut name = format!("{username}.tar.gz");
        if statat(&archive, name.as_str(), AtFlags::SYMLINK_NOFOLLOW).is_ok() {
            name = format!(
                "{username}-{}.tar.gz",
                chrono::Utc::now().format("%Y%m%d%H%M%S")
            );
        }
        let partial = format!(".{name}.partial");
        match unlinkat(&archive, partial.as_str(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(io::Error::from(e).into()),
        }
        let file = openat(
            &archive,
            partial.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .context("creating archive")?;
        let enc = flate2::write::GzEncoder::new(File::from(file), flate2::Compression::default());
        let mut tar = tar::Builder::new(enc);
        let st = fstat(&home)?;
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_mode(0o750);
        h.set_uid(u64::from(st.st_uid));
        h.set_gid(u64::from(st.st_gid));
        h.set_mtime(u64::try_from(st.st_mtime).unwrap_or(0));
        h.set_size(0);
        tar.append_data(&mut h, username, io::empty())?;
        tar_tree(&mut tar, home.as_fd(), Path::new(username), 0).context("archiving home")?;
        let enc = tar.into_inner()?;
        let file = enc.finish()?;
        file.sync_all()?;
        rename_noreplace(
            archive.as_fd(),
            OsStr::new(&partial),
            archive.as_fd(),
            OsStr::new(&name),
        )?;
        remove_tree(home.as_fd(), 0).context("removing home")?;
        drop(home);
        unlinkat(&root, username, AtFlags::REMOVEDIR).context("removing home")?;
        tracing::info!("archived home of {username} to {ARCHIVE_DIR}/{name} and removed it");
        Ok(true)
    }
}
