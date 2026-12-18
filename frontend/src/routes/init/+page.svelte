<script>
    import { goto } from '$app/navigation';
    import { get } from '#lib/translations.js';
    import { post, ADMIN_LOGIN } from '#lib/api.js';
    import AdminLocalOnly from '#lib/components/AdminLocalOnly.svelte';
    import { errorText } from '#lib/errors.js';
    import { ADMIN_USERNAME_RE, MIN_PASSWORD, MAX_PASSWORD, applyTheme, THEME_DEFAULTS, parseBar, validBar, IMAGE_ACCEPT, imageDataURL } from '#lib/utils.js';
    import BarEditor from '#lib/components/BarEditor.svelte';
    import ColorInput from '#lib/components/ColorInput.svelte';
    import {
        Card,
        Label,
        Input,
        Fileupload,
        Button,
        Alert,
    } from '#lib/components/ui/index.js';

    let { data } = $props();

    // theme colors: the page follows them while they are picked
    let themePrimary = $state(THEME_DEFAULTS.primary);
    let themeSecondary = $state(THEME_DEFAULTS.secondary);
    $effect(() => applyTheme(themePrimary, themeSecondary));
    let bar = $state(parseBar(null));

    const i18n = get();

    // svelte-ignore state_referenced_locally
    let currentStep = $state(data.admin ? 2 : 1);
    // svelte-ignore state_referenced_locally
    // the setup API exists only on the local admin origin (`/api/init` answers 404 elsewhere)
    let localOnly = $state(!data.adminAvailable);
    let submitting = $state(false);
    let success = $state(false);
    /** @type {string | null} translated error message */
    let error = $state(null);

    // Store admin info client-side
    let adminUsername = $state('');
    let adminName = $state('');
    let adminPassword = $state('');
    let adminPasswordConfirm = $state('');
    let initToken = $state('');
    // a key of the `init` namespace
    let step1Error = $state('');

    /** step 1 checks passed: on to the system settings, or create the admin account right away when
     *  the settings already exist (upgraded installation) */
    function step1Done() {
        if (!validateStep1()) return;
        if (data.configured) createAdminOnly();
        else currentStep = 2;
    }

    /** @returns {boolean} */
    function validateStep1() {
        step1Error = '';
        error = null;

        if (!ADMIN_USERNAME_RE.test(adminUsername)) {
            step1Error = 'init.error_username_format';
            return false;
        }
        if (!adminName.trim()) {
            step1Error = 'init.error_name';
            return false;
        }
        if (adminPassword.length < MIN_PASSWORD || adminPassword.length > MAX_PASSWORD) {
            step1Error = 'init.error_password_length';
            return false;
        }
        if (adminPassword !== adminPasswordConfirm) {
            step1Error = 'init.error_password_mismatch';
            return false;
        }
        if (!initToken.trim()) {
            step1Error = 'init.error_init_token';
            return false;
        }
        return true;
    }

    // settings already present: the server ignores the settings fields and keeps the existing ones
    async function createAdminOnly() {
        submitting = true;
        const response = await post('init', {
            init_token: initToken.trim(),
            username: adminUsername,
            name: adminName,
            password: adminPassword,
        });
        if (!response.ok) {
            submitting = false;
            if (response.status === 404) {
                localOnly = true;
                return;
            }
            error = errorText(i18n, response.data?.error, 'init.error_failed', response.status);
            return;
        }
        success = true;
        await goto(ADMIN_LOGIN, { invalidateAll: true });
    }


    async function handleDefaultsSubmit(event) {
        event.preventDefault();
        const formdata = new FormData(event.currentTarget);
        error = null;
        submitting = true;

        // logo / favicon (optional): sent as data URLs; without a favicon it is made from the logo
        /** @type {Record<string, string>} */
        const images = { logo: '', favicon: '' };
        for (const key of Object.keys(images)) {
            const file = formdata.get(key);
            if (file instanceof File && file.size > 0) {
                const url = await imageDataURL(file);
                if (!url) {
                    error = i18n.t(`common.error.invalid_${key}`);
                    submitting = false;
                    return;
                }
                images[key] = url;
            }
        }

        const systemSettings = {
            sitename: formdata.get('sitename') || '',
            sitename_en: formdata.get('sitename_en') || '',
            gid: formdata.get('gid') || '',
            shell: formdata.get('shell') || '',
            logo: images.logo,
            favicon: images.favicon,
            allowed_email_domains: formdata.get('allowed_email_domains') || '',
            otp_issuer: formdata.get('otp_issuer') || '',
            otp_host: formdata.get('otp_host') || '',
            theme_primary: themePrimary,
            theme_secondary: themeSecondary,
            bar: bar.map((s) => `${s.color}:${s.width}`).join(','),
        };
        // an admin is already logged in (only the system settings are missing): just save them
        const response = data.admin
            ? await post('defaults', systemSettings)
            : await post('init', {
                init_token: initToken.trim(),
                username: adminUsername,
                name: adminName,
                password: adminPassword,
                ...systemSettings,
            });

        if (!response.ok) {
            submitting = false;
            if (response.status === 404 && !data.admin) {
                localOnly = true;
                return;
            }
            error = errorText(i18n, response.data?.error, 'init.error_failed', response.status);
            return;
        }

        success = true;

        // the new admin logs in to the admin panel (password + TOTP, set up on the first login);
        // the admin login page goes on to /admin if init already started an admin session
        await goto(data.admin ? '/admin' : ADMIN_LOGIN, { invalidateAll: true });
    }
</script>

{#if localOnly}
<AdminLocalOnly />
{:else}
<!-- full screen like the login pages: on an upgraded installation (settings present) the root layout
     wraps the page in its navbar/flex area, where a plain block would shrink to its content -->
<div class="fixed inset-0 z-40 overflow-y-auto bg-gradient-to-br from-primary-50 to-secondary-100">
<div class="flex min-h-full items-center justify-center py-12 px-4">
    <div class="w-full max-w-3xl">
        <div class="mb-8">
            <div class="flex items-center justify-center">
                <div class="flex items-center space-x-4">
                    <div class="flex items-center">
                        <div class="w-10 h-10 rounded-full flex items-center justify-center text-white font-semibold
                            {currentStep >= 1 ? 'bg-primary-700' : 'bg-gray-400'}">
                            {#if currentStep >= 2}
                                <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/>
                                </svg>
                            {:else}
                                1
                            {/if}
                        </div>
                        <span class="ml-2 font-medium {currentStep >= 1 ? 'text-primary-800' : 'text-gray-500'}">
                            {i18n.t('init.step_admin')}
                        </span>
                    </div>
                    {#if !data.configured}
                    <div class="w-16 h-0.5 {currentStep >= 2 ? 'bg-primary-300' : 'bg-gray-300'}"></div>
                    <div class="flex items-center">
                        <div class="w-10 h-10 rounded-full flex items-center justify-center text-white font-semibold
                            {currentStep >= 2 ? 'bg-primary-700' : 'bg-gray-400'}">
                            2
                        </div>
                        <span class="ml-2 font-medium {currentStep >= 2 ? 'text-primary-800' : 'text-gray-500'}">
                            {i18n.t('init.step_system')}
                        </span>
                    </div>
                    {/if}
                </div>
            </div>
        </div>
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400 shadow-xl">
            {#if currentStep === 1}
                <div class="space-y-6">
                    <div class="text-center">
                        <h3 class="text-2xl font-semibold text-gray-800 mb-2">{i18n.t('init.admin_title')}</h3>
                    </div>

                    <div class="space-y-5">
                        <div class="space-y-2">
                            <Label for="init_token" class="text-gray-700 font-medium">{i18n.t('init.init_token')}</Label>
                            <Input type="password" id="init_token" bind:value={initToken} required autocomplete="off" class="text-base font-mono" />
                            <p class="text-sm text-gray-500">{i18n.t('init.init_token_hint')}</p>
                        </div>
                        <div class="space-y-2">
                            <Label for="username" class="text-gray-700 font-medium">{i18n.t('init.username')}</Label>
                            <Input type="text" id="username" bind:value={adminUsername} required
                                   placeholder={i18n.t('init.username_placeholder')} class="text-base" />
                            <p class="text-sm text-gray-500">{i18n.t('init.username_hint')}</p>
                        </div>
                        <div class="space-y-2">
                            <Label for="name" class="text-gray-700 font-medium">{i18n.t('init.name')}</Label>
                            <Input type="text" id="name" bind:value={adminName} required placeholder={i18n.t('init.name_placeholder')} class="text-base" />
                        </div>
                        <div class="space-y-2">
                            <Label for="password" class="text-gray-700 font-medium">{i18n.t('init.password')}</Label>
                            <Input type="password" id="password" bind:value={adminPassword} required autocomplete="new-password" class="text-base" />
                            <p class="text-sm text-gray-500">{i18n.t('init.password_hint', { min: MIN_PASSWORD })}</p>
                        </div>
                        <div class="space-y-2">
                            <Label for="password_confirm" class="text-gray-700 font-medium">{i18n.t('init.password_confirm')}</Label>
                            <Input type="password" id="password_confirm" bind:value={adminPasswordConfirm} required class="text-base" />
                        </div>

                        {#if step1Error}
                        <Alert color="red" class="mt-4">{i18n.t(step1Error, { min: MIN_PASSWORD })}</Alert>
                        {/if}
                        {#if data.configured && error}
                        <Alert color="red" class="mt-4">{error}</Alert>
                        {/if}
                        {#if data.configured && success}
                        <Alert color="green" class="mt-4">{i18n.t('init.success')}</Alert>
                        {/if}

                        <div class="pt-4">
                            {#if !data.configured}
                                <Button onclick={step1Done} color="blue" size="xl" class="w-full">{i18n.t('init.next')}</Button>
                            {:else if submitting}
                                <Button color="green" size="xl" disabled class="w-full">{i18n.t('init.submitting')}</Button>
                            {:else}
                                <Button onclick={step1Done} color="green" size="xl" class="w-full">{i18n.t('init.submit')}</Button>
                            {/if}
                        </div>
                    </div>
                </div>
            {:else}
                <div class="space-y-6">
                    <div class="text-center">
                        <h3 class="text-2xl font-semibold text-gray-800 mb-2">{i18n.t('init.step_system')}</h3>
                    </div>

                    <form onsubmit={handleDefaultsSubmit} class="space-y-5">
                        <div class="space-y-2">
                            <Label class="text-gray-700 font-medium">{i18n.t('init.logo')}</Label>
                            <Fileupload name="logo" accept={IMAGE_ACCEPT} />
                        </div>
                        <div class="space-y-2">
                            <Label class="text-gray-700 font-medium">{i18n.t('init.favicon')}</Label>
                            <Fileupload name="favicon" accept={IMAGE_ACCEPT} />
                        </div>
                        <div class="space-y-2">
                            <Label class="text-gray-700 font-medium">{i18n.t('init.sitename')}</Label>
                            <Input type="text" name="sitename" required placeholder={i18n.t('init.sitename_placeholder')} class="text-base" />
                        </div>
                        <div class="space-y-2">
                            <Label class="text-gray-700 font-medium">{i18n.t('init.sitename_en')}</Label>
                            <Input type="text" name="sitename_en" placeholder={i18n.t('init.sitename_en_placeholder')} class="text-base" />
                        </div>
                        <div class="grid gap-4 md:grid-cols-2">
                            <div class="space-y-2">
                                <Label class="text-gray-700 font-medium">{i18n.t('init.theme_primary')}</Label>
                                <ColorInput bind:value={themePrimary} label={i18n.t('init.theme_primary')} />
                            </div>
                            <div class="space-y-2">
                                <Label class="text-gray-700 font-medium">{i18n.t('init.theme_secondary')}</Label>
                                <ColorInput bind:value={themeSecondary} label={i18n.t('init.theme_secondary')} />
                            </div>
                        </div>
                        <div class="space-y-2">
                            <Label class="text-gray-700 font-medium">{i18n.t('init.bar')}</Label>
                            <BarEditor bind:bar primary={themePrimary} secondary={themeSecondary} />
                        </div>
                        <div class="grid gap-4 md:grid-cols-2">
                            <div class="space-y-2">
                                <Label class="text-gray-700 font-medium">{i18n.t('init.otp_issuer')}</Label>
                                <Input type="text" name="otp_issuer" maxlength="64" placeholder={i18n.t('init.otp_issuer_placeholder')} class="text-base" />
                            </div>
                            <div class="space-y-2">
                                <Label class="text-gray-700 font-medium">{i18n.t('init.otp_host')}</Label>
                                <Input type="text" name="otp_host" maxlength="253" placeholder="gate.example.org" class="text-base" />
                            </div>
                        </div>
                        <div class="space-y-2">
                            <Label class="text-gray-700 font-medium">{i18n.t('init.gid')}</Label>
                            <Input type="text" name="gid" placeholder="users" required class="text-base" />
                            <p class="text-sm text-gray-500">{i18n.t('init.gid_hint')}</p>
                        </div>
                        <div class="space-y-2">
                            <Label class="text-gray-700 font-medium">{i18n.t('init.shell')}</Label>
                            <Input type="text" name="shell" value="/bin/zsh" required class="text-base" />
                        </div>
                        <div class="space-y-2">
                            <Label class="text-gray-700 font-medium">{i18n.t('init.allowed_domains')}</Label>
                            <Input type="text" name="allowed_email_domains" placeholder="example.com,university.ac.kr" class="text-base" />
                            <p class="text-sm text-gray-500">{i18n.t('init.allowed_domains_hint')}</p>
                        </div>

                        {#if error}
                        <Alert color="red" class="mt-4">{error}</Alert>
                        {/if}

                        {#if success}
                        <Alert color="green" class="mt-4">{i18n.t('init.success')}</Alert>
                        {/if}

                        <div class="pt-4 flex gap-3">
                            <Button onclick={() => currentStep = 1} color="alternative" size="xl" class="flex-1">{i18n.t('init.previous')}</Button>
                            {#if submitting}
                                <Button color="green" size="xl" disabled class="flex-1">{i18n.t('init.submitting')}</Button>
                            {:else}
                                <Button type="submit" color="green" size="xl" class="flex-1">{i18n.t('init.submit')}</Button>
                            {/if}
                        </div>
                    </form>
                </div>
            {/if}
        </Card>
    </div>
</div>
</div>
{/if}
