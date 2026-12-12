import { error } from '@sveltejs/kit';

/** @type {import('./$types').LayoutLoad} */
export async function load({ parent }) {
    const data = await parent();
    if (!data.user?.is_staff) {
        error(404, 'Not Found');
    }
}
