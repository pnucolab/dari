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
    '/forgot-password', '/reset-password', '/logout',
];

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

        // an expired session on a protected page: back to the login page
        if (response.status === 401 && method === 'GET' && path !== 'me' && typeof location !== 'undefined'
            && !PUBLIC_PATHS.includes(location.pathname.replace(/\/+$/, '') || '/')) {
            goto('/login');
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
