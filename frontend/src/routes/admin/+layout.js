import { error, redirect } from '@sveltejs/kit';
import { ADMIN_LOCAL_ONLY, ADMIN_LOGIN } from '#lib/api.js';
import { pathAllowed, homeOf } from '#lib/adminMenu.js';

/** @type {import('./$types').LayoutLoad} */
export async function load({ parent, url }) {
    // the root layout checked the admin session of this origin (`/api/admin/me`)
    const data = await parent();
    if (!data.adminAvailable) {
        // public origin: the admin APIs do not exist here (the error page explains where to go)
        error(404, ADMIN_LOCAL_ONLY);
    }
    // a page outside the account's menu (e.g. a group admin on a system page): its first page
    const path = url.pathname.replace(/\/+$/, '');
    if (data.admin && path !== '/admin' && path !== ADMIN_LOGIN && !pathAllowed(data.admin, path)) {
        redirect(303, homeOf(data.admin));
    }
}
