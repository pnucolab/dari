import { error, redirect } from '@sveltejs/kit';
import { get, adminSession, isAdminPath, ADMIN_LOGIN, PUBLIC_PATHS, NOT_READY } from '#lib/api.js';
import { load as i18nLoad } from '#lib/translations.js';
import { setMinPassword } from '#lib/utils.js';

// Static single page app: everything runs in the browser, the API is the only backend.
export const ssr = false;
export const prerender = false;

/** @param {any} response @returns {{ sitename: string | null, logo: string | null, [key: string]: any }} */
function brandOf(response) {
    if (response.ok && response.status === 200 && response.data) {
        setMinPassword(response.data.password_min);
        return response.data;
    }
    return { sitename: null, logo: null };
}

/** @type {import('./$types').LayoutLoad} */
export async function load(event) {
    const { url } = event;
    const path = url.pathname.replace(/\/+$/, '') || '/';

    // loads the translations for the `lang` cookie and the current route
    /** @type {Record<string, any>} */
    const rtn = { ...(await i18nLoad(event)) };

    // The admin panel and the first-run setup live on the local admin origin with their own
    // session (`/api/admin/me`); the portal session (`/api/me`) is not used there.
    if (isAdminPath(path) || path === '/init') {
        const [response_brand, session] = await Promise.all([get('brand'), adminSession()]);
        const brand = brandOf(response_brand);
        rtn.brand = brand;
        rtn.adminAvailable = session.available;
        if (session.admin) rtn.admin = session.admin;

        // public origin: the pages show the "local admin address only" note
        if (!session.available || path === '/init') return rtn;

        if (!brand.sitename) redirect(303, '/init');
        if (!session.admin) {
            // no admin account yet (e.g. upgraded installation): the setup page creates the first one
            const status = await get('init');
            if (status.ok && status.status === 200 && status.data?.needs_admin) redirect(303, '/init');
        }
        if (path === ADMIN_LOGIN) {
            if (session.admin) redirect(303, '/admin');
            return rtn;
        }
        if (!session.admin) redirect(303, ADMIN_LOGIN);
        return rtn;
    }

    const [response_brand, response_me] = await Promise.all([get('brand'), get('me')]);

    const brand = brandOf(response_brand);
    rtn.brand = brand;

    // the portal works only once the first-run setup on the admin site is done (the API answers
    // 503 `not_initialized` until then)
    if (brand.initialized !== true) error(503, NOT_READY);

    const user = response_me.ok && response_me.status === 200 ? response_me.data : null;
    if (user) rtn.user = user;

    const isPublic = PUBLIC_PATHS.includes(path);

    if (isPublic) return rtn;
    if (!user) redirect(303, '/login');
    // the OTP is set up and entered once per sign-in before anything else
    if (!user.mfa_verified && path !== '/mfa') {
        redirect(303, `/mfa?next=${encodeURIComponent(url.pathname + url.search)}`);
    }
    return rtn;
}
