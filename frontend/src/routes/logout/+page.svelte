<script>
    import { onMount } from 'svelte';
    import { goto } from '$app/navigation';
    import { Card, Alert, Button } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';
    import { post } from '#lib/api.js';
    import { localPath } from '#lib/utils.js';

    let { data } = $props();

    const i18n = get();

    let failed = $state(false);

    onMount(async () => {
        const response = await post('logout');
        // 401: there is no session any more, which is what was asked for
        if (!response.ok && response.status !== 401) {
            failed = true;
            return;
        }
        // only in-app targets are followed; anything else leads to the login page
        // the OIDC provider's RP-initiated logout continues at /oauth/logout (a server endpoint)
        if (typeof data.next === 'string' && /^\/oauth\/logout([?#]|$)/.test(data.next)) {
            window.location.assign(data.next);
            return;
        }
        const target = localPath(data.next, '/login');
        await goto(target.startsWith('/login') || target === '/' ? target : '/login', { replaceState: true, invalidateAll: true });
    });
</script>

<div class="flex items-center justify-center bg-gray-100 fixed left-0 right-0 top-0 bottom-0">
    <div class="w-full max-w-sm">
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
            {#if failed}
            <Alert color="red" class="mb-4">{i18n.t('login.logout_failed')}</Alert>
            <Button href="/" class="w-full" color="blue">{i18n.t('common.back')}</Button>
            {:else}
            <p class="text-center">{i18n.t('login.logging_out')}</p>
            {/if}
        </Card>
    </div>
</div>
