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
/** Admin panel accounts (separate from portal users). */
export const ADMIN_USERNAME_RE = /^[a-z][a-z0-9_-]{2,31}$/;
export const PATH_RE = /^\/[A-Za-z0-9._/-]+$/;
/** Minimum password length: the server's PASSWORD_MIN_LENGTH, from `/api/brand` (set by the root layout). */
export let MIN_PASSWORD = 12;
/** @param {unknown} n */
export function setMinPassword(n) {
    if (Number.isInteger(n) && /** @type {number} */ (n) > 0) MIN_PASSWORD = /** @type {number} */ (n);
}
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

/**
 * A satellite's public WireGuard endpoint `host:port`: host = DNS name, IPv4 or `[IPv6]`,
 * port 1–65535 (the server checks it as well).
 * @param {string} endpoint @returns {boolean}
 */
export function validEndpoint(endpoint) {
    const m = /^(\[[0-9A-Fa-f:]+\]|[^:\s[\]]+):(\d{1,5})$/.exec(endpoint ?? '');
    if (!m) return false;
    const port = Number(m[2]);
    if (port < 1 || port > 65535) return false;
    const host = m[1];
    if (host.startsWith('[')) return validIp(host.slice(1, -1)) && host.includes(':');
    if (/^[\d.]+$/.test(host)) return ipv4ToInt(host) !== null;
    const name = host.replace(/\.$/, '');
    return name.length <= 253
        && name.split('.').every(label => /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label));
}

/** Extra TCP ports forwarded between sites: at most 20, 1–65535, never 2049 (NFS is always allowed). */
export const MAX_FORWARD_PORTS = 20;

/**
 * Normalized comma list of `site_forward_ports` ("" stays ""), or `null` when it is invalid.
 * Spaces are ignored and duplicates dropped.
 * @param {string} text @returns {string | null}
 */
export function normalizeForwardPorts(text) {
    const items = String(text ?? '').split(',').map(s => s.trim()).filter(s => s !== '');
    /** @type {number[]} */
    const ports = [];
    for (const item of items) {
        if (!/^\d{1,5}$/.test(item)) return null;
        const port = Number(item);
        if (port < 1 || port > 65535 || port === 2049) return null;
        if (!ports.includes(port)) ports.push(port);
    }
    if (ports.length > MAX_FORWARD_PORTS) return null;
    return ports.join(',');
}

/** CSS gradient of the top bar segments (`[{ color, width }]`, widths as shares of their sum).
 *  @param {{ color: string, width: number }[] | undefined} bar */
export function barGradient(bar) {
    const segs = (bar ?? []).filter((s) => Number(s.width) > 0);
    if (segs.length === 0) return '#94a3b8';
    const total = segs.reduce((a, s) => a + Number(s.width), 0);
    let at = 0;
    const stops = segs.map((s) => {
        const from = at;
        at += (Number(s.width) / total) * 100;
        return `${s.color} ${from}% ${at}%`;
    });
    return `linear-gradient(90deg, ${stops.join(', ')})`;
}

export const THEME_DEFAULTS = { primary: '#1d4ed8', secondary: '#15803d' };
const COLOR_RE = /^#[0-9a-fA-F]{6}$/;

/** Set the theme colors (CSS variables on :root; invalid or empty = default).
 *  @param {string | null | undefined} primary @param {string | null | undefined} secondary */
export function applyTheme(primary, secondary) {
    if (typeof document === 'undefined') return;
    const root = document.documentElement.style;
    root.setProperty('--brand-primary', COLOR_RE.test(primary ?? '') ? String(primary) : THEME_DEFAULTS.primary);
    root.setProperty('--brand-secondary', COLOR_RE.test(secondary ?? '') ? String(secondary) : THEME_DEFAULTS.secondary);
}

/** Logo / favicon file input: image types the server converts into the site icons. */
export const IMAGE_ACCEPT = 'image/png,image/jpeg,image/gif,image/webp,image/svg+xml,image/x-icon,image/vnd.microsoft.icon,image/bmp,.ico,.svg';
const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/svg+xml', 'image/x-icon', 'image/vnd.microsoft.icon', 'image/bmp'];

/**
 * An image file as a base64 data URL; null for an unsupported type.
 * @param {File} file @returns {Promise<string | null>}
 */
export async function imageDataURL(file) {
    // some systems give .ico / .svg files no MIME type
    const type = file.type || ({ ico: 'image/x-icon', svg: 'image/svg+xml' })[file.name.split('.').pop()?.toLowerCase() ?? ''] || '';
    if (!IMAGE_TYPES.includes(type)) return null;
    const url = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result));
        reader.onerror = () => reject(reader.error);
        reader.readAsDataURL(file);
    });
    return `data:${type};base64,${url.slice(url.indexOf(',') + 1)}`;
}

export const BAR_MAX = 8;
export const BAR_DEFAULT = '#00b600:66.3,#0047b4:33.7';

/** `#rrggbb:width,...` → [{ color, width }]
 *  @param {string | null | undefined} s */
export function parseBar(s) {
    return String(s || BAR_DEFAULT).split(',').map((seg) => {
        const [color, width] = seg.split(':');
        return { color: color.trim(), width: Number(width) };
    });
}

/** @param {{ color: string, width: number }[]} bar */
export function validBar(bar) {
    return bar.length >= 1 && bar.length <= BAR_MAX && bar.every((s) => /^#[0-9a-fA-F]{6}$/.test(s.color) && Number(s.width) > 0 && Number(s.width) <= 1000);
}
