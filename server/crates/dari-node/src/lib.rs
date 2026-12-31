//! DARI node helper (static binary `/usr/lib/dari/dari-node`, multicall):
//! `nfssudo` (argv0) CLI, `labd` (root daemon behind it), `ops` (node-ops executor),
//! `sudo-forward` (sudo audit), `scratch-purge`, and for systems without post-quantum TLS
//! `ldap-relay` (nslcd -> DARI LDAP) and `api` (node-sync's API calls).

pub mod acl;
pub mod apicall;
pub mod apt;
pub mod cli;
pub mod clientcert;
pub mod enroll;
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
pub mod relay;
pub mod scratch;
pub mod sudofwd;
