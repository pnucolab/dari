import { get } from '#lib/api.js';

/** @type {import('./$types').PageLoad} */
export async function load({ url }) {
    const key = url.searchParams.get('key');
    if (!key) {
        return { verified: false };
    }

    const response = await get(`verify-email?key=${encodeURIComponent(key)}`);
    return { verified: response.ok, otpKey: response.ok ? (response.data?.otp_key ?? null) : null };
}
