<script>
    import { Button, Alert } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';
    import { post } from '#lib/api.js';

    const i18n = get();

    /** @type {string | null} SVG data URL from the server */
    let qr = $state(null);
    let busy = $state(false);
    let failed = $state(false);

    async function createQr() {
        busy = true;
        failed = false;
        const response = await post('qr');
        busy = false;
        if (response.ok && typeof response.data?.qr === 'string' && response.data.qr.startsWith('data:image/')) {
            qr = response.data.qr;
        } else {
            failed = true;
        }
    }
</script>

<div class="mb-4">
    <ul class="mb-3 list-disc ps-5 text-sm">
        <li>FreeOTP</li>
        <li>Google Authenticator</li>
        <li>Microsoft Authenticator</li>
    </ul>
    {#if qr}
    <img src={qr} class="mx-auto w-56" alt="QR Code" />
    {:else}
    <Button class="w-full" color="blue" onclick={createQr} disabled={busy}>{i18n.t('user.otp.show_qr')}</Button>
    {/if}
    {#if failed}
    <Alert color="red" class="mt-3" dismissable>{i18n.t('user.vpn.qr_error')}</Alert>
    {/if}
</div>
