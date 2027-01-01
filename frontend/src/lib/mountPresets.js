// autofs mount option presets for NFS shares and the homes ('' = the node's default:
// rw,hard,timeo=600,retrans=2, plus nconnect=4 across sites)
export const MOUNT_PRESETS = [
    // big sequential reads and writes: large transfers, more connections
    { key: 'large', options: 'rw,hard,noatime,timeo=600,retrans=2,rsize=1048576,wsize=1048576,nconnect=8,noresvport' },
    // many small files read and written often: attribute and lookup caching
    { key: 'small', options: 'rw,hard,noatime,timeo=600,retrans=2,rsize=262144,wsize=262144,nconnect=4,actimeo=30,lookupcache=all,noresvport' },
];

/** @param {string} options @returns {'default' | 'large' | 'small' | 'custom'} */
export function presetOf(options) {
    const o = (options ?? '').trim();
    if (!o) return 'default';
    const p = MOUNT_PRESETS.find(x => x.options === o);
    return /** @type {any} */ (p ? p.key : 'custom');
}

export const MOUNT_OPTIONS_RE = /^[A-Za-z0-9=,._:-]*$/;
