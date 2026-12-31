import { redirect } from '@sveltejs/kit';
import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ parent }) {
    const { user } = await parent();
    if (!user?.profile?.is_groupadmin) redirect(303, '/');

    const response = await get('group/oauth');
    return {
        scopes: response.ok && Array.isArray(response.data) ? response.data : [],
        error: response.ok ? null : response.status,
    };
}
