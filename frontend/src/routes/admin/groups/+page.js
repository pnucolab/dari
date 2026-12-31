import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ depends }) {
    // re-run with invalidate('app:groups') after a change
    depends('app:groups');

    const [groups, directory] = await Promise.all([get('groups'), get('user-directory')]);
    if (!groups.ok) return { error: groups.status };
    return {
        groups: groups.data,
        directory: directory.ok && Array.isArray(directory.data) ? directory.data : [],
    };
}
