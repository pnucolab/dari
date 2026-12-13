//! POSIX ACLs in the kernel's xattr format (`system.posix_acl_access` / `..._default`):
//! a little-endian u32 version (2) followed by `{u16 tag, u16 perm, u32 id}` entries sorted by
//! tag, then id. Built directly — no setfacl.

pub const XATTR_ACCESS: &str = "system.posix_acl_access";
pub const XATTR_DEFAULT: &str = "system.posix_acl_default";

const VERSION: u32 = 2;
pub const USER_OBJ: u16 = 0x01;
pub const USER: u16 = 0x02;
pub const GROUP_OBJ: u16 = 0x04;
pub const GROUP: u16 = 0x08;
pub const MASK: u16 = 0x10;
pub const OTHER: u16 = 0x20;
pub const UNDEFINED_ID: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub tag: u16,
    pub perm: u16,
    pub id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Acl {
    pub entries: Vec<Entry>,
}

impl Acl {
    /// The minimal ACL equivalent to the permission bits of `mode`.
    pub fn from_mode(mode: u32) -> Acl {
        let p = |shift: u32| ((mode >> shift) & 7) as u16;
        Acl {
            entries: vec![
                Entry {
                    tag: USER_OBJ,
                    perm: p(6),
                    id: UNDEFINED_ID,
                },
                Entry {
                    tag: GROUP_OBJ,
                    perm: p(3),
                    id: UNDEFINED_ID,
                },
                Entry {
                    tag: OTHER,
                    perm: p(0),
                    id: UNDEFINED_ID,
                },
            ],
        }
    }

    pub fn decode(b: &[u8]) -> Result<Acl, String> {
        if b.len() < 4 || !(b.len() - 4).is_multiple_of(8) {
            return Err("malformed ACL xattr".into());
        }
        let version = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if version != VERSION {
            return Err(format!("unsupported ACL version {version}"));
        }
        let mut entries = Vec::new();
        for e in b[4..].as_chunks::<8>().0 {
            let tag = u16::from_le_bytes([e[0], e[1]]);
            let perm = u16::from_le_bytes([e[2], e[3]]);
            let id = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
            if ![USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER].contains(&tag) || perm > 7 {
                return Err("malformed ACL entry".into());
            }
            entries.push(Entry { tag, perm, id });
        }
        Ok(Acl { entries })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut entries = self.entries.clone();
        entries.sort_by_key(|e| {
            (
                e.tag,
                if e.tag == USER || e.tag == GROUP {
                    e.id
                } else {
                    0
                },
            )
        });
        let mut out = Vec::with_capacity(4 + 8 * entries.len());
        out.extend_from_slice(&VERSION.to_le_bytes());
        for e in entries {
            let id = if e.tag == USER || e.tag == GROUP {
                e.id
            } else {
                UNDEFINED_ID
            };
            out.extend_from_slice(&e.tag.to_le_bytes());
            out.extend_from_slice(&e.perm.to_le_bytes());
            out.extend_from_slice(&id.to_le_bytes());
        }
        out
    }

    fn get(&self, tag: u16) -> Option<u16> {
        self.entries.iter().find(|e| e.tag == tag).map(|e| e.perm)
    }

    fn set(&mut self, tag: u16, id: u32, perm: u16) {
        let named = tag == USER || tag == GROUP;
        if let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.tag == tag && (!named || e.id == id))
        {
            e.perm = perm;
        } else {
            self.entries.push(Entry {
                tag,
                perm,
                id: if named { id } else { UNDEFINED_ID },
            });
        }
    }

    pub fn set_group(&mut self, gid: u32, perm: u16) {
        self.set(GROUP, gid, perm & 7);
    }

    pub fn set_mask(&mut self, perm: u16) {
        self.set(MASK, UNDEFINED_ID, perm & 7);
    }

    /// Like setfacl's default: the mask becomes the union of the group class (owning group,
    /// named users and named groups). A mask is only kept when named entries exist or one was
    /// already present.
    pub fn recompute_mask(&mut self) {
        let union = self
            .entries
            .iter()
            .filter(|e| matches!(e.tag, GROUP_OBJ | USER | GROUP))
            .fold(0, |acc, e| acc | e.perm);
        let named = self.entries.iter().any(|e| e.tag == USER || e.tag == GROUP);
        if named || self.get(MASK).is_some() {
            self.set_mask(union);
        }
    }

    /// The base entries (owner, owning group, other) of `self`, as a starting point for a new
    /// default ACL (what setfacl does when the first default entry is added).
    pub fn base(&self) -> Acl {
        Acl {
            entries: self
                .entries
                .iter()
                .filter(|e| matches!(e.tag, USER_OBJ | GROUP_OBJ | OTHER))
                .copied()
                .collect(),
        }
    }

    /// An ACL is valid when it has exactly one owner, owning group and other entry, and a mask
    /// whenever named entries exist.
    pub fn is_valid(&self) -> bool {
        let count = |t| self.entries.iter().filter(|e| e.tag == t).count();
        let named = count(USER) + count(GROUP);
        count(USER_OBJ) == 1
            && count(GROUP_OBJ) == 1
            && count(OTHER) == 1
            && count(MASK) <= 1
            && (named == 0 || count(MASK) == 1)
    }
}

/// `rwX` semantics for the lab admin entry: rwx on directories, rw on files plus x if the file
/// has any execute bit.
pub fn lab_perm(mode: u32, is_dir: bool) -> u16 {
    if is_dir || mode & 0o111 != 0 { 7 } else { 6 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_minimal_from_mode() {
        let acl = Acl::from_mode(0o750);
        let b = acl.encode();
        assert_eq!(
            b,
            vec![
                2, 0, 0, 0, //
                1, 0, 7, 0, 0xff, 0xff, 0xff, 0xff, // user::rwx
                4, 0, 5, 0, 0xff, 0xff, 0xff, 0xff, // group::r-x
                0x20, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, // other::---
            ]
        );
        assert_eq!(Acl::decode(&b).unwrap(), acl);
    }

    #[test]
    fn named_group_and_mask_sorted() {
        let mut acl = Acl::from_mode(0o640);
        acl.set_group(90001, 6);
        acl.set_group(70005, 7);
        acl.recompute_mask();
        assert!(acl.is_valid());
        let b = acl.encode();
        let d = Acl::decode(&b).unwrap();
        let tags: Vec<(u16, u16, u32)> = d.entries.iter().map(|e| (e.tag, e.perm, e.id)).collect();
        assert_eq!(
            tags,
            vec![
                (USER_OBJ, 6, UNDEFINED_ID),
                (GROUP_OBJ, 4, UNDEFINED_ID),
                (GROUP, 7, 70005),
                (GROUP, 6, 90001),
                (MASK, 7, UNDEFINED_ID),
                (OTHER, 0, UNDEFINED_ID),
            ]
        );
        // exact bytes of the named group entry: tag 0x08, perm 7, id 70005 (0x11175)
        assert_eq!(&b[4 + 16..4 + 24], &[8, 0, 7, 0, 0x75, 0x11, 0x01, 0x00]);
        // idempotent update
        let mut again = d.clone();
        again.set_group(90001, 6);
        again.recompute_mask();
        assert_eq!(again.encode(), b);
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(Acl::decode(&[]).is_err());
        assert!(Acl::decode(&[1, 0, 0, 0]).is_err());
        assert!(Acl::decode(&[2, 0, 0, 0, 1, 0]).is_err());
        assert!(Acl::decode(&[2, 0, 0, 0, 0x40, 0, 7, 0, 0, 0, 0, 0]).is_err());
        assert!(Acl::decode(&[2, 0, 0, 0, 1, 0, 9, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn default_acl_from_base() {
        let mut access = Acl::from_mode(0o2770);
        access.set_group(90001, 7);
        access.recompute_mask();
        let mut def = access.base();
        def.set_group(70001, 7);
        def.set_group(90001, 7);
        def.set_mask(7);
        assert!(def.is_valid());
        assert_eq!(def.entries.len(), 6);
    }

    #[test]
    fn lab_perm_semantics() {
        assert_eq!(lab_perm(0o640, false), 6);
        assert_eq!(lab_perm(0o750, false), 7);
        assert_eq!(lab_perm(0o700, true), 7);
    }
}
