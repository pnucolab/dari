import { redirect } from '@sveltejs/kit';
import { homeOf } from '#lib/adminMenu.js';

/** @type {import('./$types').PageLoad} */
export async function load({ parent }) {
    const { admin } = await parent();
    redirect(303, homeOf(admin));
}
