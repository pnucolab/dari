import { redirect } from '@sveltejs/kit';

/** @type {import('./$types').PageLoad} */
export async function load({ parent }) {
    // brand and user come from the root layout
    const data = await parent();

    // If system is already configured, redirect away
    if (data.brand?.sitename) {
        redirect(303, '/login');
    }

    return { user: data.user ?? null };
}
