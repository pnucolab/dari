//! nfssudo CLI <-> labd protocol over `/run/dari/nfssudo.sock`: frames of a big-endian u32
//! length followed by one JSON message.

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const SOCKET: &str = "/run/dari/nfssudo.sock";
pub const MAX_FRAME: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ToDaemon {
    /// the words after `nfssudo`
    Request {
        argv: Vec<String>,
    },
    Password {
        password: String,
    },
    /// the user cancelled the password prompt (Ctrl-C / EOF)
    Cancel,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ToClient {
    Prompt { text: String },
    Out { text: String },
    Err { text: String },
    Exit { code: i32 },
}

fn check_len(n: usize) -> std::io::Result<()> {
    if n > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    Ok(())
}

pub fn write_frame<T: Serialize>(w: &mut impl Write, msg: &T) -> std::io::Result<()> {
    let body = serde_json::to_vec(msg)?;
    check_len(body.len())?;
    w.write_all(&(body.len() as u32).to_be_bytes())?;
    w.write_all(&body)?;
    w.flush()
}

pub fn read_frame<T: for<'de> Deserialize<'de>>(r: &mut impl Read) -> std::io::Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    check_len(n)?;
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

pub async fn write_frame_async<T: Serialize, W: AsyncWriteExt + Unpin>(
    w: &mut W,
    msg: &T,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(msg)?;
    check_len(body.len())?;
    w.write_all(&(body.len() as u32).to_be_bytes()).await?;
    w.write_all(&body).await?;
    w.flush().await
}

pub async fn read_frame_async<T: for<'de> Deserialize<'de>, R: AsyncReadExt + Unpin>(
    r: &mut R,
) -> std::io::Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let n = u32::from_be_bytes(len) as usize;
    check_len(n)?;
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let mut buf = Vec::new();
        write_frame(
            &mut buf,
            &ToDaemon::Request {
                argv: vec!["chmod".into(), "g+w".into()],
            },
        )
        .unwrap();
        assert_eq!(&buf[..4], &(buf.len() as u32 - 4).to_be_bytes());
        let msg: ToDaemon = read_frame(&mut &buf[..]).unwrap();
        assert_eq!(
            msg,
            ToDaemon::Request {
                argv: vec!["chmod".into(), "g+w".into()]
            }
        );
        let json = serde_json::to_string(&ToClient::Exit { code: 2 }).unwrap();
        assert_eq!(json, r#"{"t":"exit","code":2}"#);
        let big = (MAX_FRAME as u32 + 1).to_be_bytes();
        assert!(read_frame::<ToClient>(&mut &big[..]).is_err());
    }
}
