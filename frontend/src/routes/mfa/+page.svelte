<script>
    import { Card, Button, Label, Input, Alert } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';
    import { post } from '#lib/api.js';
    import { followNext } from '#lib/utils.js';

    let { data } = $props();

    const i18n = get();

    let code = $state('');
    let submitting = $state(false);
    /** @type {string | null} */
    let error = $state(null);
    let attempt = $state(0);

    async function handleSubmit(event) {
        event.preventDefault();
        submitting = true;
        error = null;
        const response = await post('mfa', { code: code.replace(/\s+/g, '') });
        if (response.ok) {
            await followNext(data.next);
            return;
        }
        submitting = false;
        code = '';
        attempt++;
        error = response.data?.error || (response.status === 429 ? 'rate_limited' : 'invalid_code');
    }
</script>

<div class="flex items-center justify-center bg-gray-100 fixed left-0 right-0 top-0 bottom-0">
    <div class="w-full max-w-sm">
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
            <h5 class="mb-2 text-xl font-medium text-gray-900">{i18n.t('login.mfa_title')}</h5>
            <p class="mb-4 text-sm text-gray-500">{i18n.t('login.mfa_description')}</p>
            <form onsubmit={handleSubmit}>
                <div class="mb-6">
                    <Label for="code" class="mb-2">{i18n.t('login.mfa_code')}</Label>
                    <Input type="text" id="code" name="code" bind:value={code} inputmode="numeric"
                           autocomplete="one-time-code" maxlength="10" required data-autofocus />
                </div>
                {#key attempt}
                {#if error === 'mfa_not_enrolled'}
                <Alert color="yellow" class="mb-4" dismissable>{i18n.t('login.mfa_not_enrolled')}</Alert>
                {:else if error === 'rate_limited'}
                <Alert color="red" class="mb-4" dismissable>{i18n.t('common.error.rate_limited')}</Alert>
                {:else if error}
                <Alert color="red" class="mb-4" dismissable>{i18n.t('login.mfa_invalid')}</Alert>
                {/if}
                {/key}
                <Button type="submit" class="w-full mb-4" color="green" disabled={submitting}>{i18n.t('login.mfa_submit')}</Button>
                <div class="text-center">
                    <a href="/logout" class="text-sm text-blue-600 hover:underline dark:text-blue-500">{i18n.t('common.logout')}</a>
                </div>
            </form>
        </Card>
    </div>
</div>
