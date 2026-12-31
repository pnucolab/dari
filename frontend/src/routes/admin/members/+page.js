import { redirect } from '@sveltejs/kit';
import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ parent, depends }) {
    depends('app:groups');
    const { admin } = await parent();
    if (!admin?.is_groupadmin) redirect(303, '/admin/');

    const [groups, directory] = await Promise.all([get('groups'), get('user-directory')]);
    return {
        groups: groups.ok && Array.isArray(groups.data) ? groups.data : [],
        directory: directory.ok && Array.isArray(directory.data) ? directory.data : [],
        error: groups.ok ? null : groups.status,
    };
}
