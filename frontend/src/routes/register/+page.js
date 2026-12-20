import { redirect } from '@sveltejs/kit';
import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ parent }) {
    const { brand } = await parent();
    if (brand?.registration_open === false) redirect(303, '/login');
    const res = await get('allowed-email-domains');
    return { allowed_email_domains: res.data?.allowed_email_domains || '' };
}
