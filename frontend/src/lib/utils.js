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

/** @param {string} ip @returns {number | null} an IPv4 address as an unsigned 32-bit number */
function ipv4ToInt(ip) {
    const parts = ip.split('.');
    if (parts.length !== 4) return null;
    let n = 0;
    for (const p of parts) {
        if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
        n = n * 256 + Number(p);
    }
    return n;
}

/** @param {string} cidr @returns {boolean} `<IPv4 or IPv6 address>/<prefix>` */
export function validCidr(cidr) {
    const m = /^([^/\s]+)\/(\d{1,3})$/.exec(cidr);
    if (!m || !validIp(m[1])) return false;
    return Number(m[2]) <= (m[1].includes(':') ? 128 : 32);
}

/**
 * Whether an IPv4 address lies in an IPv4 subnet; `null` when that cannot be decided here
 * (IPv6, malformed input): the server checks it anyway.
 * @param {string} ip @param {string} cidr @returns {boolean | null}
 */
export function ipInCidr(ip, cidr) {
    const m = /^([^/]+)\/(\d{1,2})$/.exec(cidr ?? '');
    const addr = ipv4ToInt(ip);
    const net = m ? ipv4ToInt(m[1]) : null;
    if (addr === null || net === null || !m || Number(m[2]) > 32) return null;
    const bits = Number(m[2]);
    if (bits === 0) return true;
    const size = 2 ** (32 - bits);
    return Math.floor(addr / size) === Math.floor(net / size);
}

/** Scratch directories: an absolute path, not `/` and not inside a system directory. */
const SCRATCH_FORBIDDEN = ['/home', '/etc', '/usr', '/var/lib/dari', '/proc', '/sys', '/dev', '/run', '/boot'];

/** @param {string} path @returns {boolean} */
export function validScratchDir(path) {
    if (!validPath(path) || path.includes('//')) return false;
    const p = path.replace(/\/+$/, '');
    return p !== '' && !SCRATCH_FORBIDDEN.some(f => p === f || p.startsWith(f + '/'));
}

/** Debian package names accepted in package requests (1–20 per request). */
export const PACKAGE_RE = /^[a-z0-9][a-z0-9+.-]{0,62}$/;
export const MAX_PACKAGES = 20;
