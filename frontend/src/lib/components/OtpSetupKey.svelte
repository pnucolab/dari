<script>
    import { Button, Label, Input, Alert } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';
    import { post } from '#lib/api.js';

    /** @type {{ otpKey: string }} the otp_setup link key */
    let { otpKey } = $props();

    const i18n = get();

    /** @type {string | null} SVG data URL from the server */
    let qr = $state(null);
    let code = $state('');
    let busy = $state(false);
    let done = $state(false);
    /** @type {string | null} */
    let error = $state(null);

    async function createQr() {
        busy = true;
        error = null;
        const r = await post('otp-setup/qr', { key: otpKey });
        busy = false;
        if (r.ok && typeof r.data?.qr === 'string' && r.data.qr.startsWith('data:image/')) qr = r.data.qr;
        else error = r.data?.error === 'invalid_token' ? 'invalid_token' : 'qr';
    }

    /** @param {SubmitEvent} event */
    async function confirm(event) {
        event.preventDefault();
        busy = true;
        error = null;
        const r = await post('otp-setup/confirm', { key: otpKey, code: code.replace(/\s+/g, '') });
        busy = false;
        if (r.ok) { done = true; return; }
        code = '';
        error = r.data?.error === 'invalid_token' ? 'invalid_token' : r.status === 429 ? 'rate_limited' : 'invalid_code';
    }
</script>

{#if done}
<Alert color="green" class="mb-4">{i18n.t('user.otp.setup_done')}</Alert>
<Button href="/login" class="w-full" color="blue">{i18n.t('user.otp.to_login')}</Button>
{:else if error === 'invalid_token'}
<Alert color="red" class="mb-4">{i18n.t('user.otp.invalid_link')}</Alert>
<Button href="/otp-setup" class="w-full" color="blue">{i18n.t('user.otp.request_again')}</Button>
{:else}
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
</div>
{#if qr}
<form onsubmit={confirm}>
    <Label for="otp-code" class="mb-2">{i18n.t('user.otp.code')}</Label>
    <Input type="text" id="otp-code" bind:value={code} inputmode="numeric" autocomplete="one-time-code" maxlength="10" required class="mb-4" />
    <Button type="submit" class="w-full" color="green" disabled={busy}>{i18n.t('user.otp.confirm')}</Button>
</form>
{/if}
{#if error === 'qr'}
<Alert color="red" class="mt-3" dismissable>{i18n.t('user.vpn.qr_error')}</Alert>
{:else if error === 'rate_limited'}
<Alert color="red" class="mt-3" dismissable>{i18n.t('common.error.rate_limited')}</Alert>
{:else if error === 'invalid_code'}
<Alert color="red" class="mt-3" dismissable>{i18n.t('user.otp.invalid_code')}</Alert>
{/if}
{/if}
