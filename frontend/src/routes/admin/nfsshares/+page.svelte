<script>
    import { page } from '$app/state';
    // admins: every item; group admins: their own groups' only
    import AllShares from './AllShares.svelte';
    import GroupShares from './GroupShares.svelte';

</script>

{#if page.data.admin?.role === 'group'}
<GroupShares />
{:else}
<AllShares />
{/if}
