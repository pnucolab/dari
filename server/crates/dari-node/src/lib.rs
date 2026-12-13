//! DARI node helper (static binary `/usr/lib/dari/dari-node`, multicall):
//! `nfssudo` (argv0) CLI, `labd` (root daemon behind it), `ops` (node-ops executor),
//! `sudo-forward` (sudo audit) and `scratch-purge`.

pub mod acl;
pub mod apt;
pub mod cli;
pub mod config;
pub mod fsops;
pub mod home;
pub mod http;
pub mod labd;
pub mod mode;
pub mod nfscmd;
pub mod ops;
pub mod paths;
pub mod proto;
pub mod scratch;
pub mod sudofwd;
