import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ depends }) {
    // re-run with invalidate('app:users') after a change
    depends('app:users');

    const [response_1, response_2, response_3] = await Promise.all([
        get('users'),
        get('guests'),
        get('deactivated'),
    ]);
    if (!response_1.ok || !response_2.ok || !response_3.ok) {
        return {
            users: [],
            guests: [],
            deactivated: [],
            error: [response_1, response_2, response_3].find((r) => !r.ok)?.status,
        };
    }

    return {
        users: response_1.data,
        guests: response_2.data,
        deactivated: response_3.data,
    };
}
