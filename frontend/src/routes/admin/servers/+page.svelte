<script>
    import { page } from '$app/state';
    // admins: every item; group admins: their own groups' only
    import AllServers from './AllServers.svelte';
    import GroupServers from './GroupServers.svelte';

</script>

{#if page.data.admin?.role === 'group'}
<GroupServers />
{:else}
<AllServers />
{/if}
