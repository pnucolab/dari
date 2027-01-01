import { MIN_PASSWORD } from './utils.js';

// Error codes the API returns as `{ "error": "<code>" }`, mapped to `common.error.<code>` translations.
const KNOWN = [
    'terminal_required', 'lab_required', 'servers_required', 'link_failed', 'link_token_required', 'invalid_link_mode',
    'invalid_mount_point', 'invalid_mount_options', 'mount_point_in_use', 'storage_server_not_found',
    'invalid_range',
    'range_overlap',
    'invalid_ldap_user',
    'ldap_password',
    'weak_password',
    'rate_limited',
    'csrf',
    'forbidden',
    'invalid_code',
    'mfa_not_enrolled',
    'invalid_username',
    'invalid_ip',
    'invalid_path',
    'conflict',
    'already_enabled',
    'cannot_deactivate',
    'cannot_delete',
    'group_in_use',
    'unknown_member',
    'not_initialized',
    'vpn_profile_not_available',
    'invalid_name',
    'invalid_redirect_uri',
    'invalid_post_logout_redirect_uri',
    'unknown_group',
    'invalid_scope',
    'invalid_audience',
    'unknown_scope',
    'not_found',
    'invalid_subnet',
    'name_taken',
    'nfs_ip_not_in_site',
    'nfs_ip_taken',
    'lab_not_allowed_group',
    'lab_only_compute',
    'invalid_scratch_dir',
    'invalid_purge_days',
    'no_wake_info',
    'invalid_export_options',
    'vpn_host_in_use',
    'no_email',
    'storage_in_use',
    'no_wake_relay',
    'invalid_offline_minutes',
    'invalid_gpu_temp',
    'invalid_package_name',
    'too_many_packages',
    'server_has_owner_lab',
    'not_lab_admin',
    'not_pending',
    'invalid_site',
    'invalid_action',
    'invalid_status',
    'labadm_gid_exhausted',
    'invalid_wg_mtu',
    'subnet_overlap',
    'invalid_endpoint',
    'invalid_central_nfs_ip',
    'invalid_forward_ports',
    'gone',
    'invalid_credentials',
    'identity_rejected',
    'identity_unavailable',
    'not_enrolled',
    'affiliation_registered',
    'lookup_expired',
    'not_staff',
    'too_many_requests',
    'cannot_disable_self',
    'last_admin',
    'invalid_token',
    'already_enrolled',
    'missing_password',
    'password_via_reset',
    'user_exists',
    'cannot_reset_self',
    'password_change_required',
    'invalid_service',
    'invalid_log_retention_days',
    'missing_settings',
    'registration_closed',
];

/**
 * Translated message of an API error code, or of `fallbackKey` for an unknown code.
 * @param {{ t: (key: string, vars?: any) => string }} i18n
 * @param {any} code `response.data?.error`
 * @param {string} fallbackKey translation key used when the code has no message of its own
 * @param {number} [status] HTTP status (429 is always "rate limited", 403 "forbidden")
 */
export function errorText(i18n, code, fallbackKey, status) {
    const name = typeof code === 'string' ? code : '';
    if (name.includes('init_token')) return i18n.t('common.error.init_token');
    if (KNOWN.includes(name)) return i18n.t(`common.error.${name}`, { min: MIN_PASSWORD });
    if (status === 429) return i18n.t('common.error.rate_limited');
    return i18n.t(fallbackKey);
}
