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
    import { USERNAME_RE, MIN_PASSWORD, MAX_PASSWORD } from '#lib/utils.js';

    let { data } = $props();

    const i18n = get();

    let submitting = $state(false);
    let allowedDomains = $derived(data.allowed_email_domains || '');
    /** registration goes through the institution's identity plugin */
    let usePlugin = $derived(data.brand?.identity_plugin === true);

    let success = $state(false);
    /** @type {string | null} translated error message */
    let error = $state(null);

    /** @type {{ id: string, name: string, department: string, position: string, status: string, active: boolean } | null} */
    let identity = $state(null);
    let lookupToken = $state('');
    let lookingUp = $state(false);

    async function handleLookup(event) {
      event.preventDefault();
      const formdata = new FormData(event.currentTarget);
      error = null;
      lookingUp = true;
      const response = await post('register/lookup', {
        id: formdata.get('ext_id'),
        password: formdata.get('ext_password'),
      });
      lookingUp = false;
      if (response.ok && response.data?.identity && response.data?.token) {
        identity = response.data.identity;
        lookupToken = response.data.token;
        return;
      }
      error = errorText(i18n, response.data?.error, 'register.error_lookup', response.status);
    }

    function lookupAgain() {
      identity = null;
      lookupToken = '';
      error = null;
    }

    async function handleSubmit(event) {
      event.preventDefault();
      const formdata = new FormData(event.currentTarget);
      const username = String(formdata.get('username') ?? '');
      const password = String(formdata.get('password') ?? '');

      error = null;
      if (password !== formdata.get('password_confirm')) {
        error = i18n.t('register.error_password_mismatch');
        return;
      }
      if (!USERNAME_RE.test(username)) {
        error = i18n.t('register.error_username_format');
        return;
      }
      if (username.startsWith('guest')) {
        error = i18n.t('register.error_username_guest');
        return;
      }
      if (password.length < MIN_PASSWORD || password.length > MAX_PASSWORD) {
        error = i18n.t('common.error.weak_password', { min: MIN_PASSWORD });
        return;
      }

      submitting = true;
      const response = await post('register', usePlugin
        ? { username, email: formdata.get('email'), password, lookup_token: lookupToken }
        : { username, name: formdata.get('name'), email: formdata.get('email'), password });
      submitting = false;

      if (response.ok) {
        success = true;
        return;
      }
      const code = response.data?.error;
      if (code === 'lookup_expired' || code === 'affiliation_registered') {
        identity = null;
        lookupToken = '';
      }
      if (code === 'User already exists') {
        error = i18n.t('register.error_user_exists');
      } else if (code === 'Linux username already exists') {
        error = i18n.t('register.error_linux_exists');
      } else {
        error = errorText(i18n, code, 'register.error_failed', response.status);
      }
    }
</script>

<div class="flex items-center justify-center bg-gray-100 fixed left-0 right-0 top-0 bottom-0 overflow-y-auto">
    <div class="w-full max-w-md my-auto py-6">
        {#if success}
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
            <h2 class="text-2xl font-bold mb-4">{i18n.t("register.title")}</h2>
            <Alert color="green" class="mb-4">{i18n.t("register.success")}</Alert>
            <Button href="/login" class="w-full" color="blue">{i18n.t("register.back_to_login")}</Button>
        </Card>
        {:else}
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
          <h2 class="text-2xl font-bold mb-4">{i18n.t("register.title")}</h2>
          {#if !usePlugin}
          <p class="text-gray-600 mb-6">{i18n.t("register.description")}</p>
          {/if}

          {#if usePlugin && !identity}
          <form onsubmit={handleLookup}>
            <div class="mb-4">
              <Label for="ext_id" class="mb-2">{i18n.t("register.id_number")}</Label>
              <Input type="text" id="ext_id" name="ext_id" autocomplete="username" maxlength={64} required />
            </div>
            <div class="mb-6">
              <Label for="ext_password" class="mb-2">{i18n.t("register.institution_password")}</Label>
              <Input type="password" id="ext_password" name="ext_password" autocomplete="current-password" required />
            </div>

            {#if error}
            {#key error}
            <Alert color="red" class="mb-4" dismissable>{error}</Alert>
            {/key}
            {/if}

            {#if lookingUp}
              <Button class="w-full mb-4" color="blue" disabled>{i18n.t("register.looking_up")}</Button>
            {:else}
              <Button type="submit" class="w-full mb-4" color="blue">{i18n.t("register.lookup")}</Button>
            {/if}

            <Button href="/login" class="w-full" color="blue" outline>{i18n.t("register.back_to_login")}</Button>
          </form>
          {:else}
          {#if identity}
          <dl class="mb-6 grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 rounded-lg border border-gray-200 bg-gray-50 p-4 text-sm">
            <dt class="font-medium text-gray-500">{i18n.t("register.id_number")}</dt>
            <dd class="text-gray-900">{identity.id}</dd>
            <dt class="font-medium text-gray-500">{i18n.t("register.name")}</dt>
            <dd class="text-gray-900">{identity.name}</dd>
            <dt class="font-medium text-gray-500">{i18n.t("register.department")}</dt>
            <dd class="text-gray-900">{identity.department}</dd>
            <dt class="font-medium text-gray-500">{i18n.t("register.position")}</dt>
            <dd class="text-gray-900">{identity.position}</dd>
            <dt class="font-medium text-gray-500">{i18n.t("register.status")}</dt>
            <dd class="text-gray-900">{identity.status || i18n.t("register.status_active")}</dd>
          </dl>
          {/if}

          <form onsubmit={handleSubmit}>
            <div class="mb-4">
              <Label for="username" class="mb-2">{i18n.t("register.username")}</Label>
              <Input type="text" id="username" name="username" required
                     placeholder={i18n.t('register.username_placeholder')} />
              <p class="text-sm text-gray-500 mt-1">{i18n.t("register.username_hint")}</p>
            </div>
            {#if !usePlugin}
            <div class="mb-4">
              <Label for="name" class="mb-2">{i18n.t("register.name")}</Label>
              <Input type="text" id="name" name="name" required />
            </div>
            {/if}
            <div class="mb-4">
              <Label for="email" class="mb-2">{i18n.t("register.email")}</Label>
              <Input type="email" id="email" name="email" required
                     placeholder={i18n.t('register.email_placeholder')} />
              {#if allowedDomains}
                <p class="text-sm text-gray-500 mt-1">{i18n.t('register.allowed_domains', { domains: allowedDomains })}</p>
              {/if}
            </div>
            <div class="mb-4">
              <Label for="password" class="mb-2">{i18n.t(usePlugin ? "register.service_password" : "register.password")}</Label>
              <Input type="password" id="password" name="password" autocomplete="new-password" minlength={MIN_PASSWORD} maxlength={MAX_PASSWORD} required />
              <p class="text-sm text-gray-500 mt-1">{i18n.t("register.password_hint", { min: MIN_PASSWORD })}</p>
            </div>
            <div class="mb-6">
              <Label for="password_confirm" class="mb-2">{i18n.t("register.password_confirm")}</Label>
              <Input type="password" id="password_confirm" name="password_confirm" autocomplete="new-password" required />
            </div>

            {#if error}
            {#key error}
            <Alert color="red" class="mb-4" dismissable>{error}</Alert>
            {/key}
            {/if}

            {#if submitting}
              <Button class="w-full mb-4" color="blue" disabled>{i18n.t("register.registering")}</Button>
            {:else}
              <Button type="submit" class="w-full mb-4" color="blue">{i18n.t("register.register")}</Button>
            {/if}

            {#if usePlugin}
              <Button type="button" class="w-full mb-4" color="blue" outline onclick={lookupAgain}>{i18n.t("register.lookup_again")}</Button>
            {/if}
            <Button href="/login" class="w-full" color="blue" outline>{i18n.t("register.back_to_login")}</Button>
          </form>
          {/if}
        </Card>
        {/if}
    </div>
</div>
