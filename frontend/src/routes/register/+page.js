import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load() {
    const res = await get('allowed-email-domains');
    return { allowed_email_domains: res.data?.allowed_email_domains || '' };
}
