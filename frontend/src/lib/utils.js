export function formatDate(datestr) {
    const date = new Date(datestr);

    const pad = (num) => String(num).padStart(2, '0');

    const formattedDate = 
        `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ` +
        `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;

    return formattedDate;
}

/**
 * Where to go after a login / MFA step: only an OAuth authorize request
 * (`/oauth/authorize...`) is ever followed; anything else (open redirects such as
 * `//evil.example` or `https://...`) falls back to `/`.
 * @param {string | null | undefined} next
 */
export function safeNext(next) {
    if (typeof next === 'string' && /^\/oauth\/authorize(?:[?#]|$)/.test(next)) return next;
    return null;
}

/** Full-page navigation to the validated `next` (OAuth authorize) or in-app navigation home. */
export async function followNext(next) {
    const target = safeNext(next);
    if (target) {
        window.location.assign(target);
        return;
    }
    const { goto } = await import('$app/navigation');
    await goto('/');
}

/** Validation rules mirrored from the server, for form hints (the server stays authoritative). */
export const USERNAME_RE = /^[a-z][a-z0-9]{0,30}$/;
export const PATH_RE = /^\/[A-Za-z0-9._/-]+$/;
export const MIN_PASSWORD = 12;
export const MAX_PASSWORD = 256;

/** @param {string} path @returns {boolean} an absolute path without `..` and not `/` */
export function validPath(path) {
    return path !== '/' && PATH_RE.test(path) && !path.split('/').includes('..');
}

/** @param {string} ip @returns {boolean} IPv4 or IPv6 address */
export function validIp(ip) {
    const v4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
    const v6 = /^[0-9A-Fa-f:]+$/;
    return v4.test(ip) || (ip.includes(':') && v6.test(ip) && ip.split(':').length >= 3 && ip.split(':').length <= 8);
}

/**
 * An in-app path from `next` (must start with a single `/`, no scheme / host / backslash).
 * @param {string | null | undefined} next
 * @param {string} fallback
 */
export function localPath(next, fallback = '/login') {
    if (typeof next === 'string' && /^\/(?![/\\])/.test(next) && !/[\r\n]/.test(next)) return next;
    return fallback;
}
