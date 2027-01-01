<script>
    import { onMount } from 'svelte';
    import {
        Card,
        Button,
        Label,
        Input,
        Checkbox,
        Alert,
    } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';
    import { post } from '#lib/api.js';
    import { followNext } from '#lib/utils.js';

    let { data } = $props();

    const i18n = get();

    let is_agreed = $state(false);
    let submitting = $state(false);
    /** @type {string | null} */
    let error = $state(null);
    let attempt = $state(0);

    // already logged in (e.g. coming back from an OAuth authorize redirect)
    onMount(() => {
        // with `next` the form is always shown (prompt=login / max_age); without it go home
        if (data.user?.mfa_verified && !data.next) followNext(null);
    });

    // step 1: ID and password (not sent yet); step 2: the OTP, sent with them in one request
    let step = $state(1);
    let id = $state('');
    let pw = $state('');
    let code = $state('');

    function toOtp(event) {
        event.preventDefault();
        const formData = new FormData(event.currentTarget);
        id = String(formData.get('id') ?? '');
        pw = String(formData.get('pw') ?? '');
        error = null;
        code = '';
        step = 2;
    }

    async function signIn() {
        submitting = true;
        error = null;
        const response = await post('login', { id, pw, agree: is_agreed, code: code.replace(/\s+/g, '') });
        if (response.ok) {
            await followNext(data.next);
            return;
        }
        submitting = false;
        error = response.data?.error || (response.status === 429 ? 'rate_limited' : 'failed');
        pw = '';
        code = '';
        step = 1;
        attempt++;
    }
    /** @param {SubmitEvent} event */
    function handleOtp(event) {
        event.preventDefault();
        signIn();
    }
</script>
  
<div class="flex items-center justify-center bg-gray-100 fixed left-0 right-0 top-0 bottom-0">
    <div class="w-full max-w-sm">
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
          {#if step === 1}
          <form onsubmit={toOtp}>
            <div class="mb-6">
              <Label for="id" class="mb-2">{i18n.t("login.id")}</Label>
              <Input type="text" id="id" name="id" autocomplete="username" value={id} required />
            </div>
            <div class="mb-2">
              <Label for="pw" class="mb-2">{i18n.t("login.pw")}</Label>
              <Input type="password" id="pw" name="pw" autocomplete="current-password" required />
            </div>
            <div class="text-right mb-6">
              <a href="/forgot-password" class="text-sm text-blue-600 hover:underline dark:text-blue-500">{i18n.t("login.forgot_password")}</a>
            </div>
            <div class="flex items-center gap-2 mb-6">
              <Checkbox color="blue" id="agree" bind:checked={is_agreed} required />
              <Label for="agree" class="mb-0">
                {@html i18n.t("login.agree")}
              </Label>
            </div>
            {#key attempt}
            {#if error === 'email_not_verified'}
            <Alert color="yellow" class="mb-4" dismissable>{i18n.t("login.email_not_verified")}</Alert>
            {:else if error === 'pending_approval'}
            <Alert color="yellow" class="mb-4" dismissable>{i18n.t("login.pending_approval")}</Alert>
            {:else if error === 'account_deactivated'}
            <Alert color="red" class="mb-4" dismissable>{i18n.t("login.account_deactivated")}</Alert>
            {:else if error === 'rate_limited'}
            <Alert color="red" class="mb-4" dismissable>{i18n.t("login.rate_limited")}</Alert>
            {:else if error}
            <Alert color="red" class="mb-4" dismissable>{i18n.t("login.login.failed")}</Alert>
            {/if}
            {/key}
            {#if submitting}
              <Button class="w-full" color="green" disabled>{i18n.t("login.login")}</Button>
            {:else}
              <Button type="submit" class="w-full" color="green">{i18n.t("login.login")}</Button>
            {/if}

            {#if data.brand?.registration_open !== false}
            <div class="flex items-center my-4">
              <hr class="flex-grow border-gray-300" />
              <span class="px-3 text-sm text-gray-500">{i18n.t("login.or")}</span>
              <hr class="flex-grow border-gray-300" />
            </div>

            <Button href="/register" class="w-full" color="blue" outline>{i18n.t("login.register")}</Button>
            {/if}
          </form>
          {:else}
          <form onsubmit={handleOtp}>
            <div class="mb-6">
              <Label for="code" class="mb-2">{i18n.t("login.mfa_code")}</Label>
              <Input type="text" id="code" name="code" bind:value={code} inputmode="numeric"
                     autocomplete="one-time-code" maxlength="10" required data-autofocus />
            </div>
            <Button type="submit" class="w-full mb-4" color="green" disabled={submitting}>{i18n.t("login.mfa_submit")}</Button>
            <div class="flex justify-between">
              <button type="button" class="text-sm text-blue-600 hover:underline dark:text-blue-500" onclick={() => { step = 1; pw = ''; }}>{i18n.t("login.back")}</button>
              <a href="/otp-setup" class="text-sm text-blue-600 hover:underline dark:text-blue-500">{i18n.t("login.otp_setup")}</a>
            </div>
          </form>
          {/if}
        </Card>
    </div>
</div>
