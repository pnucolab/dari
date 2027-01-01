<script>
    import { page } from '$app/state';
    import { Card, Button, Alert } from '#lib/components/ui/index.js';
    import OtpSetupKey from '#lib/components/OtpSetupKey.svelte';
    import { get } from '#lib/translations.js';

    const i18n = get();

    // only through an emailed link (sent by an admin)
    const otpKey = page.url.searchParams.get('key') ?? '';
</script>

<div class="flex items-center justify-center bg-gray-100 fixed left-0 right-0 top-0 bottom-0">
    <div class="w-full max-w-sm">
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
            <h5 class="mb-4 text-xl font-medium text-gray-900">{i18n.t('user.otp.setup_title')}</h5>
            {#if otpKey}
            <OtpSetupKey {otpKey} />
            {:else}
            <Alert color="red" class="mb-4">{i18n.t('user.otp.invalid_link')}</Alert>
            <Button href="/login" class="w-full" color="blue">{i18n.t('user.otp.to_login')}</Button>
            {/if}
        </Card>
    </div>
</div>
