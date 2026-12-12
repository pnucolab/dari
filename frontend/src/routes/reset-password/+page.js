/** @type {import('./$types').PageLoad} */
export async function load({ url }) {
    const uid = url.searchParams.get('uid');
    const token = url.searchParams.get('token');
    return { uid, token };
}
