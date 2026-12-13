import { redirect } from '@sveltejs/kit';
import { get, ADMIN_LOGIN } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ parent }) {
    // brand and the admin session come from the root layout
    const data = await parent();

    // public origin: the setup runs only on the local admin address (the page shows a note)
    if (!data.adminAvailable) {
        if (data.brand?.sitename) redirect(303, '/login');
        return { admin: null, adminAvailable: false, configured: false };
    }

    // admin origin: the server tells whether an admin account and the system settings exist
    // (an upgraded installation has settings but no admin account yet)
    const response = await get('init');
    const status = response.ok && response.status === 200 ? response.data : null;
    const configured = status ? !!status.configured : !!data.brand?.sitename;
    const needsAdmin = status ? !!status.needs_admin : !data.brand?.sitename;

    if (data.admin) {
        // logged in: only missing system settings are left to set up here
        if (configured) redirect(303, '/admin');
    } else if (!needsAdmin) {
        redirect(303, ADMIN_LOGIN);
    }

    return { admin: data.admin ?? null, adminAvailable: true, configured };
}
