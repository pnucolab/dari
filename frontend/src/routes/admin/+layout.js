import { error } from '@sveltejs/kit';
import { ADMIN_LOCAL_ONLY } from '#lib/api.js';

/** @type {import('./$types').LayoutLoad} */
export async function load({ parent }) {
    // the root layout checked the admin session of this origin (`/api/admin/me`)
    const data = await parent();
    if (!data.adminAvailable) {
        // public origin: the admin APIs do not exist here (the error page explains where to go)
        error(404, ADMIN_LOCAL_ONLY);
    }
}
