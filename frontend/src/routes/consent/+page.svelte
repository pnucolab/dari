<script>
    import { Card, Button, Alert } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';
    import { post } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';

    let { data } = $props();

    const i18n = get();

    let busy = $state(false);
    /** @type {string | null} */
    let error = $state(null);

    // known scopes have a translated description, others are shown as they are
    const KNOWN_SCOPES = ['openid', 'profile', 'email', 'groups', 'offline_access', 'dari:admin'];
    const scopeLabel = (/** @type {string} */ scope) =>
        KNOWN_SCOPES.includes(scope) ? i18n.t(`login.scope.${scope.replace(':', '_')}`) : (data.info?.scope_names?.[scope] ?? scope);

    async function decide(approve) {
        busy = true;
        error = null;
        const response = await post('oauth/consent', { request: data.request, approve });
        if (response.ok && typeof response.data?.redirect === 'string') {
            // the browser goes back to the OAuth client (or to the authorize endpoint)
            window.location.assign(response.data.redirect);
            return;
        }
        busy = false;
        error = errorText(i18n, response.data?.error, 'login.consent_failed', response.status);
    }
</script>

<div class="flex items-center justify-center bg-gray-100 fixed left-0 right-0 top-0 bottom-0">
    <div class="w-full max-w-md">
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
            {#if data.redirecting}
            <p class="text-center">{i18n.t('login.redirecting')}</p>
            {:else if data.failed || !data.info}
            <Alert color="red" class="mb-4">{i18n.t('login.consent_invalid')}</Alert>
            <Button href="/" class="w-full" color="blue">{i18n.t('common.back')}</Button>
            {:else}
            <h5 class="mb-2 text-xl font-medium text-gray-900">{i18n.t('login.consent_title')}</h5>
            <p class="mb-4 text-sm">
                {i18n.t('login.consent_description', { client: data.info.client_name, user: data.info.user?.username ?? data.user?.username ?? '' })}
            </p>
            {#if data.info.redirect_origin}
            <p class="mb-4 text-sm">{i18n.t('login.consent_destination')}: <span class="font-medium break-all text-gray-900">{data.info.redirect_origin}</span></p>
            {/if}
            <ul class="mb-6 ml-6 list-disc text-sm text-gray-700">
                {#each data.info.scopes ?? [] as scope}
                <li><span class="font-medium">{scope}</span> - {scopeLabel(scope)}</li>
                {/each}
            </ul>
            {#if error}
            <Alert color="red" class="mb-4">{error}</Alert>
            {/if}
            <div class="flex gap-3">
                <Button color="green" class="flex-1" disabled={busy} onclick={() => decide(true)}>{i18n.t('login.consent_approve')}</Button>
                <Button color="alternative" class="flex-1" disabled={busy} onclick={() => decide(false)}>{i18n.t('login.consent_deny')}</Button>
            </div>
            {/if}
        </Card>
    </div>
</div>
