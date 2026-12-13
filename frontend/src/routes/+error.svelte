<script>
    import { page } from '$app/state';
    import { ADMIN_LOCAL_ONLY, NOT_READY } from '#lib/api.js';
    import { get } from '#lib/translations.js';

    const i18n = get();
    import AdminLocalOnly from '#lib/components/AdminLocalOnly.svelte';
</script>

{#if page.error?.message === ADMIN_LOCAL_ONLY}
<AdminLocalOnly />
{:else if page.error?.message === NOT_READY}
<div class="flex mx-auto flex-col text-center items-center justify-center fixed left-0 right-0 top-16 bottom-14 px-4">
    <h6 class="text-lg font-bold text-gray-900">{i18n.t('common.site_not_ready')}</h6>
</div>
{:else}
<div class="flex mx-auto flex-col text-center items-center justify-center fixed left-0 right-0 top-16 bottom-14">
    <h1 class="mb-4 text-5xl font-extrabold text-gray-900">{page.status}</h1>
    <h6 class="text-lg font-bold text-gray-900">{page.error?.message}</h6>
</div>
{/if}
