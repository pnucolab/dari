//! `nfssudo` (argv0): thin client of labd. It only forwards its arguments, reads the password
//! from /dev/tty without echo when asked, and prints what the daemon sends.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;

use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};

use crate::nfscmd::{self, Cmd, USAGE};
use crate::proto::{self, ToClient, ToDaemon};

/// Read one line from the controlling terminal with echo and signals off (Ctrl-C arrives as a
/// byte and cancels).
fn read_password(prompt: &str) -> io::Result<String> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOCTTY.bits() as i32)
        .open("/dev/tty")
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("a terminal is required to read the password ({e})"),
            )
        })?;
    let orig = tcgetattr(&tty)?;
    let mut t = orig.clone();
    t.local_modes.remove(LocalModes::ECHO | LocalModes::ISIG);
    t.local_modes.insert(LocalModes::ICANON);
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    tcsetattr(&tty, OptionalActions::Flush, &t)?;
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    let res = loop {
        match tty.read(&mut byte) {
            Ok(0) => break Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(_) => match byte[0] {
                b'\n' | b'\r' => break Ok(()),
                3 => break Err(io::Error::from(io::ErrorKind::Interrupted)),
                b => {
                    if line.len() > 1024 {
                        break Err(io::Error::other("password too long"));
                    }
                    line.push(b);
                }
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => break Err(e),
        }
    };
    let _ = tcsetattr(&tty, OptionalActions::Flush, &orig);
    let _ = tty.write_all(b"\n");
    res?;
    String::from_utf8(line).map_err(|_| io::Error::other("the password is not valid UTF-8"))
}

pub fn main(argv: &[String]) -> i32 {
    match nfscmd::parse(argv) {
        Ok(Cmd::Help) => {
            println!("{USAGE}");
            return 0;
        }
        Ok(_) => {}
        Err(e) => {
            eprintln!("nfssudo: {e}\n{USAGE}");
            return 2;
        }
    }
    let mut sock = match UnixStream::connect(proto::SOCKET) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "nfssudo: cannot reach the nfssudo service at {} ({e})",
                proto::SOCKET
            );
            return 1;
        }
    };
    if let Err(e) = proto::write_frame(
        &mut sock,
        &ToDaemon::Request {
            argv: argv.to_vec(),
        },
    ) {
        eprintln!("nfssudo: {e}");
        return 1;
    }
    loop {
        let msg: ToClient = match proto::read_frame(&mut sock) {
            Ok(m) => m,
            Err(_) => {
                eprintln!("nfssudo: the nfssudo service closed the connection");
                return 1;
            }
        };
        match msg {
            ToClient::Prompt { text } => {
                let reply = match read_password(&text) {
                    Ok(password) => ToDaemon::Password { password },
                    Err(e) => {
                        if e.kind() != io::ErrorKind::Interrupted
                            && e.kind() != io::ErrorKind::UnexpectedEof
                        {
                            eprintln!("nfssudo: {e}");
                        }
                        let _ = proto::write_frame(&mut sock, &ToDaemon::Cancel);
                        return if e.kind() == io::ErrorKind::Interrupted {
                            130
                        } else {
                            1
                        };
                    }
                };
                if proto::write_frame(&mut sock, &reply).is_err() {
                    eprintln!("nfssudo: the nfssudo service closed the connection");
                    return 1;
                }
            }
            ToClient::Out { text } => {
                print!("{text}");
                let _ = io::stdout().flush();
            }
            ToClient::Err { text } => eprint!("{text}"),
            ToClient::Exit { code } => return code,
        }
    }
}
