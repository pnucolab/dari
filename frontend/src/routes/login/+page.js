/** @type {import('./$types').PageLoad} */
export async function load({ url }) {
    return { next: url.searchParams.get('next') };
}
