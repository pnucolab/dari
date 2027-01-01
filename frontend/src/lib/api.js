// Client for the DARI HTTP API (same origin, `/api/<path>`).
//
// Every call sends the session cookie (`credentials: 'same-origin'`) and the CSRF header the
// server requires on non-GET requests. Results have the shape `{ ok, status, data }`
// (`data` is the parsed JSON body, or the text of a non-JSON body); a network failure gives
// `{ ok: false, status: 0, data: null, error }`.
import { goto } from '$app/navigation';

const BASE = '/api/';

// Pages that work without a session: a 401 there never redirects to the login page.
export const PUBLIC_PATHS = [
    '/init', '/login', '/register', '/verify-email', '/privacy',
    '/forgot-password', '/reset-password', '/logout', '/otp-setup',
];

// The admin panel (`/admin*`) is served only on the local admin origin with its own session
// (`/api/admin/me`, `/api/admin/login`); the public origin answers its APIs with 404.
export const ADMIN_LOGIN = '/admin/login';
// `error(404, ADMIN_LOCAL_ONLY)` on the public origin: the error page shows the "local admin address" note
export const ADMIN_LOCAL_ONLY = 'admin_local_only';
// `error(503, NOT_READY)` on the public origin before the first-run setup: the "not set up yet" page
export const NOT_READY = 'not_ready';

/** @param {string} path a URL path @returns {boolean} an admin panel page */
export function isAdminPath(path) {
    return /^\/admin(\/|$)/.test(path);
}

/**
 * A plain object from FormData / Map / object. Empty values are kept as they are.
 * @param {FormData | Map<string, any> | Record<string, any> | undefined | null} data
 */
export function toObject(data) {
    if (data === undefined || data === null) return undefined;
    if (typeof FormData !== 'undefined' && data instanceof FormData) {
        /** @type {Record<string, any>} */
        const obj = {};
        data.forEach((value, key) => { if (typeof value === 'string') obj[key] = value; });
        return obj;
    }
    if (data instanceof Map) return Object.fromEntries(data);
    return data;
}

/** Query string (with a leading `?`) of the not-empty values of `params`. */
export function qs(params) {
    const search = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
        if (value !== undefined && value !== null && value !== '') search.set(key, String(value));
    }
    const text = search.toString();
    return text ? `?${text}` : '';
}

/**
 * @param {{ method: string, path: string, data?: any }} request
 */
async function send({ method, path, data }) {
    /** @type {RequestInit} */
    const options = {
        method,
        credentials: 'same-origin',
        headers: { 'Accept': 'application/json', 'X-DARI-CSRF': '1' },
    };

    if (method !== 'GET') {
        const body = toObject(data);
        if (body !== undefined) {
            options.headers = { ...options.headers, 'Content-Type': 'application/json' };
            options.body = JSON.stringify(body);
        }
    }

    try {
        const response = await fetch(BASE + path.replace(/^\/+/, ''), options);
        const contentType = response.headers.get('content-type');

        let responseData = null;
        if (contentType && contentType.includes('application/json')) {
            responseData = await response.json().catch(() => null);
        } else {
            responseData = await response.text().catch(() => null);
        }

        if (response.status === 401 && typeof location !== 'undefined') {
            const page = location.pathname.replace(/\/+$/, '') || '/';
            if (isAdminPath(page)) {
                // the admin session (admin origin) expired: back to the admin login page, for any method
                if (page !== ADMIN_LOGIN && path !== 'admin/me') goto(ADMIN_LOGIN);
            } else if (method === 'GET' && path !== 'me' && !PUBLIC_PATHS.includes(page)) {
                // an expired session on a protected page: back to the login page
                goto('/login');
            }
        }
        // the OTP of this sign-in is still missing (e.g. the session predates it)
        if (response.status === 403 && typeof location !== 'undefined' && !isAdminPath(location.pathname)
            && (responseData?.error === 'mfa_required' || responseData?.error === 'mfa_enroll_required')
            && location.pathname !== '/mfa') {
            goto(`/mfa?next=${encodeURIComponent(location.pathname + location.search)}`);
        }

        return { ok: response.ok, status: response.status, data: responseData };
    } catch (error) {
        console.error('Fetch error:', error);
        return { ok: false, status: 0, data: null, error: String(error?.message ?? error) };
    }
}

export const get = (/** @type {string} */ path) => send({ method: 'GET', path });
export const del = (/** @type {string} */ path, data = undefined) => send({ method: 'DELETE', path, data });
export const post = (/** @type {string} */ path, data = undefined) => send({ method: 'POST', path, data });
export const put = (/** @type {string} */ path, data = undefined) => send({ method: 'PUT', path, data });
export const patch = (/** @type {string} */ path, data = undefined) => send({ method: 'PATCH', path, data });

/**
 * The admin session of this origin (`GET /api/admin/me`): `available` is false on the public
 * origin (404), `admin` the logged-in admin account (`{ username, name }`) or null.
 * @returns {Promise<{ available: boolean, admin: any }>}
 */
export async function adminSession() {
    const response = await get('admin/me');
    if (response.status === 404) return { available: false, admin: null };
    return { available: true, admin: response.ok && response.status === 200 ? response.data : null };
}
