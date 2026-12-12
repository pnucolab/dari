// Error codes the API returns as `{ "error": "<code>" }`, mapped to `common.error.<code>` translations.
const KNOWN = [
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
    'not_found',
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
    if (KNOWN.includes(name)) return i18n.t(`common.error.${name}`);
    if (status === 429) return i18n.t('common.error.rate_limited');
    return i18n.t(fallbackKey);
}
