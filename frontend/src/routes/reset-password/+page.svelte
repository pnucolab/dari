<script>
    import {
        Card,
        Button,
        Label,
        Input,
        Alert,
    } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';
    import { post } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { MIN_PASSWORD, MAX_PASSWORD } from '#lib/utils.js';

    let { data } = $props();

    const i18n = get();

    let newPassword = $state('');
    let confirmPassword = $state('');
    let submitting = $state(false);
    let mismatch = $state(false);

    let success = $state(false);
    /** @type {string | null} translated error message */
    let error = $state(null);

    async function handleSubmit(event) {
      event.preventDefault();
      error = null;
      if (newPassword !== confirmPassword) {
        mismatch = true;
        return;
      }
      mismatch = false;
      submitting = true;
      const response = await post('reset-password', {
        uid: data.uid,
        token: data.token,
        new_password: newPassword,
      });
      submitting = false;
      if (response.ok) {
        success = true;
        return;
      }
      error = errorText(i18n, response.data?.error, 'reset-password.failed', response.status);
    }
</script>

<div class="flex items-center justify-center bg-gray-100 fixed left-0 right-0 top-0 bottom-0">
    <div class="w-full max-w-sm">
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
            {#if success}
            <Alert color="green" class="mb-4">{i18n.t("reset-password.success")}</Alert>
            <Button href="/login" class="w-full" color="blue">{i18n.t("reset-password.back_to_login")}</Button>
            {:else if !data.uid || !data.token}
            <Alert color="red" class="mb-4">{i18n.t("reset-password.failed")}</Alert>
            <Button href="/login" class="w-full" color="blue">{i18n.t("reset-password.back_to_login")}</Button>
            {:else}
            <h5 class="mb-4 text-xl font-medium text-gray-900">{i18n.t("reset-password.title")}</h5>
            <form onsubmit={handleSubmit}>
                <div class="mb-4">
                    <Label for="new_password" class="mb-2">{i18n.t("reset-password.new_password")}</Label>
                    <Input type="password" id="new_password" name="new_password" bind:value={newPassword} autocomplete="new-password" minlength={MIN_PASSWORD} maxlength={MAX_PASSWORD} required />
                    <p class="text-sm text-gray-500 mt-1">{i18n.t("reset-password.password_hint", { min: MIN_PASSWORD })}</p>
                </div>
                <div class="mb-6">
                    <Label for="confirm_password" class="mb-2">{i18n.t("reset-password.confirm_password")}</Label>
                    <Input type="password" id="confirm_password" name="confirm_password" bind:value={confirmPassword} autocomplete="new-password" required />
                </div>
                {#if mismatch}
                <Alert color="red" class="mb-4" dismissable>{i18n.t("reset-password.password_mismatch")}</Alert>
                {/if}
                {#if error}
                {#key error}
                <Alert color="red" class="mb-4" dismissable>{error}</Alert>
                {/key}
                {/if}
                {#if submitting}
                <Button class="w-full mb-4" color="blue" disabled>{i18n.t("reset-password.submitting")}</Button>
                {:else}
                <Button type="submit" class="w-full mb-4" color="blue">{i18n.t("reset-password.submit")}</Button>
                {/if}
                <div class="text-center">
                  <a href="/login" class="text-sm text-blue-600 hover:underline dark:text-blue-500">{i18n.t("reset-password.back_to_login")}</a>
                </div>
            </form>
            {/if}
        </Card>
    </div>
</div>
