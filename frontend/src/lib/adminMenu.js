// Admin panel menu: top-level sections (navbar) and their pages (sidebar).
// Admin accounts see the `admin` pages (`superuser`: superusers only); group / lab admins
// (role `group`) see only the pages whose `group` test passes for them.

/**
 * @typedef {{ role?: string, is_superuser?: boolean, is_groupadmin?: boolean, lab_admin?: boolean }} AdminMe
 * @typedef {{ href: string, icon: string, label: string, admin?: boolean, superuser?: boolean, group?: (a: AdminMe) => boolean }} MenuItem
 * @typedef {{ key: string, label: string, items: MenuItem[] }} MenuSection
 */

/** @type {MenuSection[]} */
export const ADMIN_SECTIONS = [
    {
        key: 'users',
        label: 'admin.section.users',
        items: [
            { href: '/admin/users', icon: 'user', label: 'admin.menu.users', admin: true },
            { href: '/admin/members', icon: 'users-group', label: 'admin.menu.members', group: (a) => !!a.is_groupadmin },
            { href: '/admin/groups', icon: 'users-group', label: 'common.group_manage', admin: true },
            { href: '/admin/group-oauth', icon: 'key', label: 'user.oauth.menu', group: (a) => !!a.is_groupadmin },
            { href: '/admin/lab', icon: 'flask', label: 'user.lab.menu', group: (a) => !!a.lab_admin },
        ],
    },
    {
        key: 'servers',
        label: 'admin.section.servers',
        items: [
            { href: '/admin/servers', icon: 'server', label: 'admin.menu.servers', admin: true, group: (a) => !!a.is_groupadmin },
            { href: '/admin/nfsshares', icon: 'folder', label: 'admin.menu.nfsshares', admin: true, group: (a) => !!a.is_groupadmin },
            { href: '/admin/vpn', icon: 'shield', label: 'admin.menu.vpn', admin: true, group: (a) => !!a.is_groupadmin },
            { href: '/admin/email', icon: 'envelope', label: 'admin.menu.email', superuser: true, group: (a) => !!a.is_groupadmin },
            { href: '/admin/packages', icon: 'archive', label: 'admin.menu.packages', admin: true },
            { href: '/admin/logs', icon: 'clipboard-list', label: 'admin.menu.logs', admin: true, group: (a) => !!a.is_groupadmin },
        ],
    },
    {
        key: 'system',
        label: 'admin.section.system',
        items: [
            { href: '/admin/sites', icon: 'building', label: 'admin.menu.sites', admin: true },
            { href: '/admin/enroll', icon: 'server', label: 'admin.menu.enroll', admin: true },
            { href: '/admin/oauth', icon: 'key', label: 'admin.menu.oauth', admin: true },
            { href: '/admin/accounts', icon: 'avatar', label: 'admin.menu.accounts', admin: true },
            { href: '/admin/transfer', icon: 'user', label: 'admin.users.transfer_title', superuser: true },
            { href: '/admin/settings', icon: 'adjustments-horizontal', label: 'admin.menu.settings', superuser: true },
        ],
    },
];

/** @param {AdminMe | null | undefined} a @param {MenuItem} item */
export function itemVisible(a, item) {
    if (!a) return false;
    if (a.role === 'group') return !!item.group?.(a);
    return !!item.admin || (!!item.superuser && a.is_superuser === true);
}

/** @param {AdminMe | null | undefined} a @param {MenuSection} section */
export function visibleItems(a, section) {
    return section.items.filter((item) => itemVisible(a, item));
}

/** @param {AdminMe | null | undefined} a */
export function visibleSections(a) {
    return ADMIN_SECTIONS.filter((s) => visibleItems(a, s).length > 0);
}

/** @param {string} path */
function under(path, href) {
    const p = path.replace(/\/+$/, '');
    return p === href || p.startsWith(href + '/');
}

/** Section of an admin page path (null: none). @param {string} path */
export function sectionOf(path) {
    return ADMIN_SECTIONS.find((s) => s.items.some((item) => under(path, item.href))) ?? null;
}

/** May `a` open the admin page `path`? @param {AdminMe | null | undefined} a @param {string} path */
export function pathAllowed(a, path) {
    return ADMIN_SECTIONS.some((s) => s.items.some((item) => under(path, item.href) && itemVisible(a, item)));
}

/** First page `a` may open. @param {AdminMe | null | undefined} a */
export function homeOf(a) {
    for (const s of visibleSections(a)) return visibleItems(a, s)[0].href + '/';
    return '/admin/login/';
}
