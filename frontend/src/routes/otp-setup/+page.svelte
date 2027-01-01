<script>
    import { page } from '$app/state';
    import { Card, Button, Label, Input, Alert } from '#lib/components/ui/index.js';
    import OtpSetupKey from '#lib/components/OtpSetupKey.svelte';
    import { get } from '#lib/translations.js';
    import { post } from '#lib/api.js';

    const i18n = get();

    const otpKey = page.url.searchParams.get('key') ?? '';
    let username = $state('');
    let busy = $state(false);
    let sent = $state(false);
    /** @type {string | null} */
    let error = $state(null);

    /** @param {SubmitEvent} event */
    async function request(event) {
        event.preventDefault();
        busy = true;
        error = null;
        const r = await post('otp-setup/request', { username: username.trim() });
        busy = false;
        if (r.ok) sent = true;
        else error = r.status === 429 ? 'rate_limited' : 'failed';
    }
</script>

<div class="flex items-center justify-center bg-gray-100 fixed left-0 right-0 top-0 bottom-0">
    <div class="w-full max-w-sm">
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
            <h5 class="mb-4 text-xl font-medium text-gray-900">{i18n.t('user.otp.setup_title')}</h5>
            {#if otpKey}
            <OtpSetupKey {otpKey} />
            {:else if sent}
            <Alert color="green" class="mb-4">{i18n.t('user.otp.link_sent')}</Alert>
            <Button href="/login" class="w-full" color="blue">{i18n.t('user.otp.to_login')}</Button>
            {:else}
            <form onsubmit={request}>
                <Label for="otp-username" class="mb-2">{i18n.t('user.otp.username')}</Label>
                <Input type="text" id="otp-username" bind:value={username} autocomplete="username" required class="mb-4" />
                {#if error === 'rate_limited'}
                <Alert color="red" class="mb-4" dismissable>{i18n.t('common.error.rate_limited')}</Alert>
                {:else if error}
                <Alert color="red" class="mb-4" dismissable>{i18n.t('user.otp.request_failed')}</Alert>
                {/if}
                <Button type="submit" class="w-full mb-4" color="blue" disabled={busy}>{i18n.t('user.otp.send_link')}</Button>
                <div class="text-center">
                    <a href="/login" class="text-sm text-blue-600 hover:underline dark:text-blue-500">{i18n.t('user.otp.to_login')}</a>
                </div>
            </form>
            {/if}
        </Card>
    </div>
</div>
