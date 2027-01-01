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
        if (data.user && !data.next) followNext(null);
    });

    async function handleSubmit(event) {
        event.preventDefault();
        const formData = new FormData(event.currentTarget);
        submitting = true;
        error = null;
        const response = await post('login', {
            id: formData.get('id'),
            pw: formData.get('pw'),
            agree: is_agreed,
        });
        if (response.ok) {
            // the server set the session cookie; the OTP comes next, at every sign-in
            window.location.assign(data.next ? `/mfa?next=${encodeURIComponent(data.next)}` : '/mfa');
            return;
        }
        submitting = false;
        error = response.data?.error || (response.status === 429 ? 'rate_limited' : 'failed');
        attempt++;
    }
</script>
  
<div class="flex items-center justify-center bg-gray-100 fixed left-0 right-0 top-0 bottom-0">
    <div class="w-full max-w-sm">
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
          <form onsubmit={handleSubmit}>
            <div class="mb-6">
              <Label for="id" class="mb-2">{i18n.t("login.id")}</Label>
              <Input type="text" id="id" name="id" autocomplete="username" required />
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
        </Card>
    </div>
</div>
