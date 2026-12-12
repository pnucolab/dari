import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load() {
    const response = await get('defaults');

    return {
        defaults: response.ok && response.data ? response.data : {},
        failed: !response.ok,
    };
}
