import { redirect } from '@sveltejs/kit';
import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ parent }) {
	// guests without a Linux account have nothing to see here
	const { user } = await parent();
	if (user?.is_guest && !user.linux) redirect(303, '/');

	let servers = [];
	const response = await get('myservers');
	if (response.ok && response.status === 200) {
		servers = response.data;
	}

	return {
		servers
	};
}
