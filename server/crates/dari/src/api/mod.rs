//! Portal API (`/api/*`), same paths as the old Django Ninja API (see plan for changes).

pub mod admin;
pub mod auth;
pub mod common;
pub mod enroll;
pub mod groupoauth;
pub mod groups;
pub mod lab;
pub mod node;
pub mod servers;
pub mod settings;
pub mod sites;
pub mod users;
pub mod vpn;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, post};

use crate::state::Shared;
use crate::web::session::session_layer;

/// logo (8 MiB) + favicon (2 MiB) data URLs and the other settings
const BIG_BODY: usize = 10 * 1024 * 1024 + 64 * 1024;
const SMALL_BODY: usize = 64 * 1024;

/// Routes of the public listener (portal users, nodes, satellites); group / lab admins manage on
/// the admin listener.
/// **No admin-panel route is mounted here** (they answer 404 on the public site).
pub fn public_router(state: Shared) -> Router {
    let api = Router::new()
        .route("/brand", get(settings::brand))
        .route("/favicon.ico", get(crate::icons::favicon_ico))
        .route("/favicon.png", get(crate::icons::favicon_png))
        .route("/apple-touch-icon.png", get(crate::icons::touch_icon))
        .route("/allowed-email-domains", get(settings::allowed_email_domains))
        .route("/login", post(auth::login))
        .route("/logout", post(auth::logout))
        .route("/register", post(auth::register))
        .route("/register/lookup", post(auth::register_lookup))
        .route("/verify-email", get(auth::verify_email))
        .route("/forgot-password", post(auth::forgot_password))
        .route("/otp-setup/request", post(auth::otp_setup_request))
        .route("/otp-setup/qr", post(auth::otp_setup_qr))
        .route("/otp-setup/confirm", post(auth::otp_setup_confirm))
        .route("/reset-password", post(auth::reset_password))
        .route("/password", post(auth::change_password))
        .route("/me", get(auth::me))
        .route("/mfa", post(auth::mfa))
        .route("/logs", get(users::logs))
        .route("/myservers", get(servers::myservers))
        .route("/qr", post(vpn::qr))
        .route("/vpn/profile", get(vpn::vpn_profile))
        // compute / storage nodes and site satellites (bearer API keys)
        .route("/node/config", get(servers::node_config))
        .route("/node/ldap-credential", post(servers::node_ldap_credential))
        .route("/node/wireguard", post(servers::node_wireguard))
        .route("/node/client-cert", post(servers::node_client_cert))
        .route("/node/enroll", post(enroll::enroll))
        .route("/node/logins", post(servers::node_logins))
        .route("/node/mounts", post(servers::node_mounts))
        .route("/node/stats", post(servers::node_stats))
        .route("/node/nic", post(servers::node_nic))
        .route("/server/wake", post(servers::wake_server))
        .route("/server/access", post(servers::server_access))
        .route("/lab/server/wake", post(servers::lab_wake_server))
        .route("/alert-settings", get(crate::alerts::get_settings).post(crate::alerts::set_settings))
        .route("/storage/config", get(servers::storage_config))
        .route("/storage/export-candidates", post(servers::storage_export_candidates))
        .route("/site/config", get(sites::site_config))
        .route("/site/register", post(sites::site_register))
        .route("/site/heartbeat", post(sites::site_heartbeat))
        .route("/node/ops/next", get(node::ops_next))
        .route("/node/ops/result", post(node::ops_result))
        .route("/node/nfssudo/auth", post(node::nfssudo_auth))
        .route("/node/nfssudo/op", get(node::nfssudo_status).post(node::nfssudo_op))
        .route("/node/nfssudo/log", get(node::nfssudo_log))
        .route("/node/audit", post(node::node_audit))
        .layer(DefaultBodyLimit::max(SMALL_BODY))
        .layer(middleware::from_fn_with_state(state.clone(), session_layer))
        .with_state(state);
    Router::new().nest("/api", api)
}

/// Routes of the admin listener (unix socket behind caddy-admin). Admin-account authentication;
/// the session / terminal / CSRF / audit layers are added by `web::admin_app`.
pub fn admin_router(state: Shared) -> Router {
    let api = Router::new()
        .route("/brand", get(settings::brand))
        .route("/favicon.ico", get(crate::icons::favicon_ico))
        .route("/favicon.png", get(crate::icons::favicon_png))
        .route("/apple-touch-icon.png", get(crate::icons::touch_icon))
        .route("/allowed-email-domains", get(settings::allowed_email_domains))
        .route("/init", get(auth::init_status).post(auth::init).layer(DefaultBodyLimit::max(BIG_BODY)))
        .route("/admin/login", post(admin::login))
        .route("/admin/logout", post(admin::logout))
        .route("/admin/me", get(admin::me))
        .route("/admin/mfa-enroll", get(admin::mfa_enroll_get).post(admin::mfa_enroll_post))
        .route("/admin/accounts", get(admin::accounts))
        .route("/admin/account", post(admin::save_account))
        .route("/admin/account/disable", post(admin::disable_account))
        .route("/admin/account/reset", post(admin::reset_account))
        .route("/admin/access-logs", get(admin::access_logs))
        .route("/users", get(users::users))
        .route("/guests", get(users::guests))
        .route("/deactivated", get(users::deactivated))
        .route("/user", axum::routing::patch(users::patch_user).delete(users::delete_user))
        .route("/guest", post(users::guest))
        .route("/transfer", post(users::transfer))
        .route("/enroll-ranges", get(enroll::list).post(enroll::save).delete(enroll::delete))
        .route("/groupadmins", get(users::groupadmins))
        .route("/user-directory", get(users::user_directory))
        .route("/groupadmin", post(users::set_groupadmin).delete(users::delete_groupadmin))
        .route("/groups", get(groups::groups))
        .route(
            "/group",
            post(groups::create_group).put(groups::update_group).delete(groups::delete_group),
        )
        .route(
            "/defaults",
            get(settings::get_defaults).post(settings::set_defaults).layer(DefaultBodyLimit::max(BIG_BODY)),
        )
        .route("/smtp", get(settings::smtp_get).post(settings::smtp_set))
        .route("/smtp/test", post(settings::smtp_test))
        .route("/emailsend", post(settings::emailsend))
        .route("/servers", get(servers::servers))
        .route("/servers/stats", get(servers::servers_stats))
        .route("/server", post(servers::save_server).delete(servers::delete_server))
        .route("/server/rotate-key", post(servers::rotate_key))
        .route("/nfsshares", get(servers::nfsshares))
        .route("/vpn-hosts", get(servers::vpn_hosts))
        .route("/vpn-host", post(servers::save_vpn_host).delete(servers::delete_vpn_host))
        .route("/nfsshare", post(servers::save_share).delete(servers::delete_share))
        .route("/dari-home-server", get(servers::get_home_server).post(servers::set_home_server))
        .route("/storage-exports", get(servers::storage_exports))
        .route("/mount-reports", get(servers::mount_reports))
        .route("/sites", get(sites::sites))
        .route("/site", post(sites::save_site).delete(sites::delete_site))
        .route("/site/rotate-key", post(sites::rotate_site_key))
        // admins see everything, group / lab admins (role `group`) their own groups and labs
        .route("/lab/activity", get(lab::activity))
        .route("/package-requests", get(lab::list).post(lab::create).delete(lab::delete))
        .route("/package-requests/servers", get(lab::servers))
        .route("/package-requests/decide", post(lab::decide))
        .route("/lab/mine", get(lab::mine))
        .route("/lab/servers", get(servers::lab_servers))
        .route("/lab/servers/stats", get(servers::lab_servers_stats))
        .route("/lab/server", post(servers::lab_save_server).delete(servers::lab_delete_server))
        .route("/lab/server/rotate-key", post(servers::lab_rotate_key))
        .route("/group/oauth", get(groupoauth::list).put(groupoauth::update).delete(groupoauth::block))
        .layer(DefaultBodyLimit::max(SMALL_BODY))
        .with_state(state);
    Router::new().nest("/api", api)
}
