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

    const i18n = get();

    let submitting = $state(false);

    let success = $state(false);
    /** @type {string | null} translated error message */
    let error = $state(null);

    async function handleSubmit(event) {
      event.preventDefault();
      const formdata = new FormData(event.currentTarget);
      submitting = true;
      error = null;
      const response = await post('forgot-password', {
        username: formdata.get('username'),
        email: formdata.get('email'),
      });
      submitting = false;
      if (response.ok) {
        success = true;
        return;
      }
      // only rate limiting is reported: the answer never says whether the account exists
      error = errorText(i18n, response.data?.error, 'forgot-password.failed', response.status);
    }
</script>

<div class="flex items-center justify-center bg-gray-100 fixed left-0 right-0 top-0 bottom-0">
    <div class="w-full max-w-sm">
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
            {#if success}
            <Alert color="green" class="mb-4">{i18n.t("forgot-password.success")}</Alert>
            <Button href="/login" class="w-full" color="blue">{i18n.t("forgot-password.back_to_login")}</Button>
            {:else}
            <h5 class="mb-2 text-xl font-medium text-gray-900">{i18n.t("forgot-password.title")}</h5>
            <p class="mb-4 text-sm text-gray-500">{i18n.t("forgot-password.description")}</p>
            <form onsubmit={handleSubmit}>
                <div class="mb-4">
                    <Label for="username" class="mb-2">{i18n.t("forgot-password.username")}</Label>
                    <Input type="text" id="username" name="username" required />
                </div>
                <div class="mb-6">
                    <Label for="email" class="mb-2">{i18n.t("forgot-password.email")}</Label>
                    <Input type="email" id="email" name="email" required />
                </div>
                {#if error}
                {#key error}
                <Alert color="red" class="mb-4" dismissable>{error}</Alert>
                {/key}
                {/if}
                {#if submitting}
                <Button class="w-full mb-4" color="blue" disabled>{i18n.t("forgot-password.submitting")}</Button>
                {:else}
                <Button type="submit" class="w-full mb-4" color="blue">{i18n.t("forgot-password.submit")}</Button>
                {/if}
                <div class="text-center">
                  <a href="/login" class="text-sm text-blue-600 hover:underline dark:text-blue-500">{i18n.t("forgot-password.back_to_login")}</a>
                </div>
            </form>
            {/if}
        </Card>
    </div>
</div>
