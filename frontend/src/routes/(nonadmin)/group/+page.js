import { redirect } from '@sveltejs/kit';
import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ parent }) {
    const data = await parent();
    if (!data.user?.profile?.is_groupadmin) redirect(302, '/');

    const response = await get('groups');
    if (!response.ok || response.status !== 200) {
        return {
            error: response.status
        };
    }

    return {
        groups: response.data
    };
}
