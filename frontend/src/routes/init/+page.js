import { redirect } from '@sveltejs/kit';
import { ADMIN_LOGIN } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ parent }) {
    // brand and the admin session come from the root layout
    const data = await parent();

    // If system is already configured, redirect away (admin origin: the admin panel)
    if (data.brand?.sitename) {
        redirect(303, data.adminAvailable ? (data.admin ? '/admin' : ADMIN_LOGIN) : '/login');
    }

    // `adminAvailable` false: public origin, the setup runs only on the local admin address
    return { admin: data.admin ?? null, adminAvailable: !!data.adminAvailable };
}
