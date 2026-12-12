import { error, redirect } from '@sveltejs/kit';
import { get } from '#lib/api.js';
import { load as i18nLoad } from '#lib/translations.js';
import { PUBLIC_PATHS } from '#lib/api.js';

// Static single page app: everything runs in the browser, the API is the only backend.
export const ssr = false;
export const prerender = false;

/** @type {import('./$types').LayoutLoad} */
export async function load(event) {
    const { url } = event;
    const path = url.pathname.replace(/\/+$/, '') || '/';

    // loads the translations for the `lang` cookie and the current route
    const rtn = { ...(await i18nLoad(event)) };

    const [response_brand, response_me] = await Promise.all([get('brand'), get('me')]);

    let brand = { sitename: null, logo: null };
    if (response_brand.ok && response_brand.status === 200 && response_brand.data) {
        brand = response_brand.data;
    }
    rtn.brand = brand;

    const user = response_me.ok && response_me.status === 200 ? response_me.data : null;
    if (user) rtn.user = user;

    const isPublic = PUBLIC_PATHS.includes(path);

    if (isPublic) {
        // not initialized yet and nobody logged in: the setup page (/init and /logout stay reachable)
        if (path !== '/init' && path !== '/logout' && !user && !brand.sitename) {
            redirect(303, '/init');
        }
        return rtn;
    }

    if (!user) {
        // no user logged in - check if the system needs initialization
        if (!brand.sitename) redirect(303, '/init');
        redirect(303, '/login');
    }

    if (!brand.sitename && !user.is_staff) {
        // initialization is the admin's job
        error(500, 'System not initialized');
    }
    if (!brand.sitename && user.is_staff) {
        redirect(303, '/init');
    }

    return rtn;
}
