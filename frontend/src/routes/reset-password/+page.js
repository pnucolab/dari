/** @type {import('./$types').PageLoad} */
export async function load({ url }) {
    // the e-mail link: /reset-password?token=…
    const token = url.searchParams.get('token');
    return { token };
}
