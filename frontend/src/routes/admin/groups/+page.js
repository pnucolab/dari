import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ depends }) {
    // re-run with invalidate('app:groups') after a change
    depends('app:groups');

    const [response, response2] = await Promise.all([get('groups'), get('groupadmins')]);
    if (!response.ok || !response2.ok) {
        return {
            error: (!response.ok ? response : response2).status
        };
    }

    return {
        groups: response.data,
        admins: response2.data
    };
}
