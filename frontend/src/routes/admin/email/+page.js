import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ parent, depends }) {
    // re-run with invalidate('app:smtp') after the settings were saved
    depends('app:smtp');
    const data = await parent();

    // current SMTP settings for the "SMTP settings" modal (the password is never returned)
    // SMTP settings: superusers only
    const response = data.admin?.is_superuser ? await get('smtp') : null;
    const smtp = response && response.ok && response.status === 200 ? response.data : null;

    return {
        smtp,
        adminEmail: data.admin?.email || '',
    };
}
