import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ url }) {
    // the original authorize query string, without the leading `?`
    const request = url.search.replace(/^\?/, '');
    const response = await get(`oauth/consent-info?${request}`);
    if (!response.ok && typeof response.data?.redirect === 'string') {
        // the server answers an invalid request with the URL to send the browser to
        window.location.assign(response.data.redirect);
        return { request, info: null, failed: false, redirecting: true };
    }
    if (response.ok && response.data) {
        return { request, info: response.data, failed: false };
    }
    return { request, info: null, failed: true };
}
