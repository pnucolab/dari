import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load() {
	let servers = [];
	const response = await get('myservers');
	if (response.ok && response.status === 200) {
		servers = response.data;
	}

	return {
		// the profile needs a session: the download is a same-origin request carrying the cookie
		profileUrl: '/api/vpn/profile',
		servers
	};
}
