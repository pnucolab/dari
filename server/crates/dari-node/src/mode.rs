//! `chmod` modes for nfssudo: octal (≤ 0o2777, no setuid/sticky) or a symbolic comma list of
//! `[ugoa]*[+-=][rwxXs]*` clauses, where `s` is only accepted for exactly `g`.
//! Whatever is requested, the result never carries setuid or sticky, and setgid only on
//! directories.

pub const INVALID_MODE: &str = "invalid_mode";

const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;
const S_ISVTX: u32 = 0o1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeSpec {
    Octal(u32),
    Symbolic(Vec<Clause>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clause {
    /// bit mask of the affected classes: 0o700 (u), 0o070 (g), 0o007 (o)
    who: u32,
    op: char,
    r: bool,
    w: bool,
    x: bool,
    big_x: bool,
    setgid: bool,
}

pub fn parse(s: &str) -> Result<ModeSpec, &'static str> {
    if s.is_empty() || s.len() > 64 {
        return Err(INVALID_MODE);
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        if s.len() > 4 || s.bytes().any(|b| b > b'7') {
            return Err(INVALID_MODE);
        }
        let v = u32::from_str_radix(s, 8).map_err(|_| INVALID_MODE)?;
        if v & (S_ISUID | S_ISVTX) != 0 || v > 0o2777 {
            return Err(INVALID_MODE);
        }
        return Ok(ModeSpec::Octal(v));
    }
    let mut clauses = Vec::new();
    for part in s.split(',') {
        let op_pos = part.find(['+', '-', '=']).ok_or(INVALID_MODE)?;
        let (who_s, rest) = part.split_at(op_pos);
        let op = rest.chars().next().ok_or(INVALID_MODE)?;
        let perms = &rest[1..];
        let mut who = 0;
        let mut only_g = !who_s.is_empty();
        for c in who_s.chars() {
            match c {
                'u' => who |= 0o700,
                'g' => who |= 0o070,
                'o' => who |= 0o007,
                'a' => who |= 0o777,
                _ => return Err(INVALID_MODE),
            }
            if c != 'g' {
                only_g = false;
            }
        }
        if who_s.is_empty() {
            who = 0o777;
        }
        let mut c = Clause {
            who,
            op,
            r: false,
            w: false,
            x: false,
            big_x: false,
            setgid: false,
        };
        for p in perms.chars() {
            match p {
                'r' => c.r = true,
                'w' => c.w = true,
                'x' => c.x = true,
                'X' => c.big_x = true,
                // setgid only for the group class; `u+s`, `+s`, `a+s` would mean setuid
                's' if only_g => c.setgid = true,
                _ => return Err(INVALID_MODE),
            }
        }
        clauses.push(c);
    }
    Ok(ModeSpec::Symbolic(clauses))
}

/// New permission bits (0o7777 range) for an entry whose current mode is `old`.
pub fn apply(spec: &ModeSpec, old: u32, is_dir: bool) -> u32 {
    let old = old & 0o7777;
    let mut m = match spec {
        ModeSpec::Octal(v) => {
            let mut m = *v;
            // like GNU chmod: a numeric mode keeps an existing setgid bit on directories
            if is_dir && m & S_ISGID == 0 {
                m |= old & S_ISGID;
            }
            m
        }
        ModeSpec::Symbolic(clauses) => {
            let mut m = old;
            for c in clauses {
                let mut bits = 0;
                if c.r {
                    bits |= 0o444;
                }
                if c.w {
                    bits |= 0o222;
                }
                if c.x || (c.big_x && (is_dir || m & 0o111 != 0)) {
                    bits |= 0o111;
                }
                bits &= c.who;
                if c.setgid {
                    bits |= S_ISGID;
                }
                match c.op {
                    '+' => m |= bits,
                    '-' => m &= !bits,
                    _ => {
                        // '=': reset the classes, keeping a directory's setgid unless the
                        // clause is about the group class and sets it explicitly
                        let mut clear = c.who;
                        if c.who & 0o070 != 0 && !is_dir {
                            clear |= S_ISGID;
                        }
                        m = (m & !clear) | bits;
                    }
                }
            }
            m
        }
    };
    m &= !(S_ISUID | S_ISVTX);
    if !is_dir {
        m &= !S_ISGID;
    }
    m & 0o7777
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ap(s: &str, old: u32, dir: bool) -> u32 {
        apply(&parse(s).unwrap(), old, dir)
    }

    #[test]
    fn octal_modes() {
        assert_eq!(ap("755", 0o600, false), 0o755);
        assert_eq!(ap("0640", 0o777, false), 0o640);
        assert_eq!(ap("2775", 0o755, true), 0o2775);
        // setgid only on directories
        assert_eq!(ap("2775", 0o755, false), 0o775);
        // a numeric mode keeps a directory's setgid
        assert_eq!(ap("770", 0o2755, true), 0o2770);
        assert_eq!(ap("7", 0o2755, false), 0o007);
    }

    #[test]
    fn refused_modes() {
        for bad in [
            "4755", "1777", "6755", "3777", "04755", "8", "00755", "", "u+s", "+s", "a+s", "ug+s",
            "o+t", "+t", "g+t", "u+S", "z+r", "g*w", "g+w,,o-r", "755x", "u", "rwx",
        ] {
            assert_eq!(parse(bad), Err(INVALID_MODE), "{bad:?} must be refused");
        }
    }

    #[test]
    fn symbolic_modes() {
        assert_eq!(ap("g+w,o-rwx", 0o644, false), 0o660);
        assert_eq!(ap("u=rwx,g=rx,o=", 0o000, false), 0o750);
        assert_eq!(ap("+x", 0o644, false), 0o755);
        assert_eq!(ap("a-w", 0o666, false), 0o444);
        assert_eq!(ap("g+s", 0o770, true), 0o2770);
        assert_eq!(ap("gg+s", 0o770, true), 0o2770);
        assert_eq!(ap("g+s", 0o770, false), 0o770);
        assert_eq!(ap("g-s", 0o2770, true), 0o770);
        assert_eq!(ap("g=rx", 0o2770, true), 0o2750);
        assert_eq!(ap("g=rxs", 0o770, true), 0o2750);
        // X: only directories or files that already have an execute bit
        assert_eq!(ap("g+X", 0o600, false), 0o600);
        assert_eq!(ap("g+X", 0o700, false), 0o710);
        assert_eq!(ap("g+X", 0o700, true), 0o710);
        assert_eq!(ap("o=", 0o777, false), 0o770);
    }

    #[test]
    fn strips_setuid_and_sticky_always() {
        assert_eq!(ap("u+w", 0o4555, false), 0o755);
        assert_eq!(ap("o+r", 0o1773, true), 0o777);
        assert_eq!(ap("755", 0o4755, false), 0o755);
        assert_eq!(ap("g+r", 0o2750, false), 0o750);
    }
}
