import { redirect } from '@sveltejs/kit';
import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ parent }) {
    // only for admins of at least one lab (group admins)
    const { user } = await parent();
    if (!user?.lab_admin) redirect(303, '/');

    const [labs, servers] = await Promise.all([get('lab/mine'), get('package-requests/servers')]);
    return {
        labs: labs.ok && Array.isArray(labs.data) ? labs.data : [],
        packageServers: servers.ok && Array.isArray(servers.data) ? servers.data : [],
    };
}
