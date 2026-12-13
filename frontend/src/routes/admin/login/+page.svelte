<script>
    /*
        Login of the admin panel (admin origin only, dedicated admin accounts, own session), in two
        steps: first the username and password only; once the server has accepted them it answers
        `mfa_required` (step "otp": the TOTP code is asked on its own screen and sent together with
        the credentials again) or, for an account without TOTP, `mfa_enrollment_required` with an
        enrollment token (step "enroll": QR / secret, then the first code logs in).
    */
    import { tick } from 'svelte';
    import { goto } from '$app/navigation';
    import { Card, Button, Label, Input, Alert } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { MIN_PASSWORD, MAX_PASSWORD } from '#lib/utils.js';

    const i18n = get();

    /** @type {'login' | 'otp' | 'enroll'} */
    let step = $state('login');
    let username = $state('');
    let password = $state('');
    let otp = $state('');
    let submitting = $state(false);
    /** @type {string | null} translated message */
    let error = $state(null);
    let attempt = $state(0);

    // enrollment
    let enrollToken = $state('');
    /** @type {{ secret: string, otpauth_uri: string, qr?: string, password_change_required?: boolean } | null} */
    let enrollment = $state(null);
    let enrollCode = $state('');
    // new account / after a reset: a new password is set together with the first code
    let passwordChange = $state(false);
    let newPassword = $state('');
    let newPasswordConfirm = $state('');

    const code = (/** @type {string} */ value) => value.replace(/\s+/g, '');

    /** @param {any} response @param {string} fallbackKey */
    function fail(response, fallbackKey) {
        submitting = false;
        error = errorText(i18n, response.data?.error, fallbackKey, response.status);
        attempt++;
    }

    async function loggedIn() {
        await goto('/admin', { replaceState: true, invalidateAll: true });
    }

    /** @param {SubmitEvent} event */
    async function handleLogin(event) {
        event.preventDefault();
        submitting = true;
        error = null;
        const response = await post('admin/login', { username: username.trim(), password });
        if (response.ok) {
            await loggedIn();
            return;
        }
        const name = response.data?.error;
        if (name === 'mfa_enrollment_required' && typeof response.data?.enroll_token === 'string') {
            await startEnrollment(response.data.enroll_token, response.data.password_change_required === true);
            return;
        }
        if (name === 'mfa_required') {
            // credentials accepted: the TOTP code on the next screen
            otp = '';
            submitting = false;
            step = 'otp';
            await tick();
            document.getElementById('otp')?.focus();
            return;
        }
        if (name === 'account_locked') {
            locked(response);
            return;
        }
        fail(response, 'admin.login.failed');
    }

    /** @param {any} response */
    function locked(response) {
        const seconds = Number(response.data?.retry_after);
        submitting = false;
        error = i18n.t('common.error.account_locked', { minutes: Number.isFinite(seconds) && seconds > 0 ? Math.ceil(seconds / 60) : 15 });
        attempt++;
    }

    /** step 2: the TOTP code, sent with the credentials accepted in step 1
     *  @param {SubmitEvent} event */
    async function handleOtp(event) {
        event.preventDefault();
        submitting = true;
        error = null;
        const response = await post('admin/login', { username: username.trim(), password, otp: code(otp) });
        if (response.ok) {
            await loggedIn();
            return;
        }
        const name = response.data?.error;
        otp = '';
        if (name === 'account_locked') {
            // too many wrong codes: back to the first step with the lock message
            backToLogin();
            locked(response);
            return;
        }
        if (name === 'invalid_code' || name === 'mfa_required') {
            fail(response, 'admin.login.otp_invalid');
            await tick();
            document.getElementById('otp')?.focus();
            return;
        }
        // credentials no longer accepted (password changed, account disabled, …): start over
        backToLogin();
        fail(response, 'admin.login.failed');
    }

    /** @param {string} token @param {boolean} changePassword */
    async function startEnrollment(token, changePassword) {
        enrollToken = token;
        const response = await apiGet(`admin/mfa-enroll${qs({ enroll_token: token })}`);
        submitting = false;
        if (!response.ok || typeof response.data?.secret !== 'string') {
            fail(response, 'admin.login.enroll_failed');
            return;
        }
        enrollment = response.data;
        passwordChange = changePassword || response.data.password_change_required === true;
        newPassword = '';
        newPasswordConfirm = '';
        enrollCode = '';
        error = null;
        step = 'enroll';
    }

    /** @param {SubmitEvent} event */
    async function handleEnroll(event) {
        event.preventDefault();
        error = null;
        if (passwordChange) {
            if (newPassword.length < MIN_PASSWORD || newPassword.length > MAX_PASSWORD) {
                error = i18n.t('admin.login.error_password_length');
                attempt++;
                return;
            }
            if (newPassword !== newPasswordConfirm) {
                error = i18n.t('admin.login.error_password_mismatch');
                attempt++;
                return;
            }
        }
        submitting = true;
        const response = await post('admin/mfa-enroll', {
            enroll_token: enrollToken,
            otp: code(enrollCode),
            ...(passwordChange ? { new_password: newPassword } : {}),
        });
        if (response.ok) {
            await loggedIn();
            return;
        }
        enrollCode = '';
        const name = response.data?.error;
        if (name === 'invalid_token' || name === 'already_enrolled') {
            // the enrollment token expired / was used: start over with the password
            backToLogin();
        } else if (name === 'password_change_required') {
            passwordChange = true;
        }
        fail(response, 'admin.login.otp_invalid');
    }

    function backToLogin() {
        step = 'login';
        enrollment = null;
        enrollToken = '';
        passwordChange = false;
        newPassword = '';
        newPasswordConfirm = '';
        password = '';
        otp = '';
        error = null;
    }

    let qr = $derived(typeof enrollment?.qr === 'string' && enrollment.qr.startsWith('data:image/') ? enrollment.qr : null);
</script>

<div class="flex items-center justify-center bg-gray-100 fixed left-0 right-0 top-0 bottom-0 overflow-y-auto py-6">
    <div class="w-full max-w-sm">
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
            {#if step === 'login'}
            <h5 class="mb-1 text-xl font-medium text-gray-900">{i18n.t('admin.login.title')}</h5>
            <p class="mb-6 text-sm text-gray-500">{i18n.t('admin.login.description')}</p>
            <form onsubmit={handleLogin}>
                <div class="mb-4">
                    <Label for="username" class="mb-2">{i18n.t('admin.login.username')}</Label>
                    <Input type="text" id="username" name="username" bind:value={username} autocomplete="username" required data-autofocus />
                </div>
                <div class="mb-4">
                    <Label for="password" class="mb-2">{i18n.t('admin.login.password')}</Label>
                    <Input type="password" id="password" name="password" bind:value={password} autocomplete="current-password" required />
                </div>
                {#key attempt}
                {#if error}
                <Alert color="red" class="mb-4" dismissable>{error}</Alert>
                {/if}
                {/key}
                <Button type="submit" class="w-full mt-2" color="green" disabled={submitting}>{i18n.t('admin.login.next')}</Button>
            </form>
            {:else if step === 'otp'}
            <h5 class="mb-1 text-xl font-medium text-gray-900">{i18n.t('admin.login.otp_title')}</h5>
            <p class="mb-1 text-sm text-gray-500">{i18n.t('admin.login.otp_description')}</p>
            <p class="mb-6 text-sm text-gray-700">{i18n.t('admin.login.username')}: <span class="font-medium">{username.trim()}</span></p>
            <form onsubmit={handleOtp}>
                <div class="mb-6">
                    <Label for="otp" class="mb-2">{i18n.t('admin.login.otp')}</Label>
                    <Input type="text" id="otp" name="otp" bind:value={otp} inputmode="numeric"
                           autocomplete="one-time-code" maxlength="10" required />
                </div>
                {#key attempt}
                {#if error}
                <Alert color="red" class="mb-4" dismissable>{error}</Alert>
                {/if}
                {/key}
                <Button type="submit" class="w-full mb-4" color="green" disabled={submitting}>{i18n.t('admin.login.submit')}</Button>
                <div class="text-center">
                    <button type="button" class="text-sm text-blue-600 hover:underline" onclick={backToLogin}>{i18n.t('common.back')}</button>
                </div>
            </form>
            {:else if enrollment}
            <h5 class="mb-1 text-xl font-medium text-gray-900">{i18n.t('admin.login.enroll_title')}</h5>
            <p class="mb-4 text-sm text-gray-500">{i18n.t('admin.login.enroll_description')}</p>
            {#if qr}
            <img src={qr} class="mx-auto mb-4 w-56 h-56" alt={i18n.t('admin.login.enroll_qr')} />
            {/if}
            <div class="mb-2">
                <span class="block mb-1 text-sm font-medium text-gray-900">{i18n.t('admin.login.enroll_secret')}</span>
                <code class="block rounded-sm bg-gray-100 px-2 py-1 text-sm text-gray-900 break-all select-all">{enrollment.secret}</code>
            </div>
            {#if enrollment.otpauth_uri}
            <details class="mb-4 text-xs">
                <summary class="cursor-pointer text-gray-500">{i18n.t('admin.login.enroll_uri')}</summary>
                <code class="mt-1 block rounded-sm bg-gray-100 px-2 py-1 text-gray-900 break-all select-all">{enrollment.otpauth_uri}</code>
            </details>
            {/if}
            <form onsubmit={handleEnroll}>
                {#if passwordChange}
                <p class="mb-3 text-sm text-gray-700">{i18n.t('admin.login.new_password_intro')}</p>
                <div class="mb-4">
                    <Label for="new_password" class="mb-2">{i18n.t('admin.login.new_password')}</Label>
                    <Input type="password" id="new_password" name="new_password" bind:value={newPassword} autocomplete="new-password" required />
                    <p class="mt-1 text-xs text-gray-500">{i18n.t('admin.login.new_password_hint')}</p>
                </div>
                <div class="mb-4">
                    <Label for="new_password_confirm" class="mb-2">{i18n.t('admin.login.new_password_confirm')}</Label>
                    <Input type="password" id="new_password_confirm" name="new_password_confirm" bind:value={newPasswordConfirm} autocomplete="new-password" required />
                </div>
                {/if}
                <div class="mb-6">
                    <Label for="enroll_code" class="mb-2">{i18n.t('admin.login.enroll_code')}</Label>
                    <Input type="text" id="enroll_code" name="enroll_code" bind:value={enrollCode} inputmode="numeric"
                           autocomplete="one-time-code" maxlength="10" required />
                </div>
                {#key attempt}
                {#if error}
                <Alert color="red" class="mb-4" dismissable>{error}</Alert>
                {/if}
                {/key}
                <Button type="submit" class="w-full mb-4" color="green" disabled={submitting}>{i18n.t('admin.login.enroll_submit')}</Button>
                <div class="text-center">
                    <button type="button" class="text-sm text-blue-600 hover:underline" onclick={backToLogin}>{i18n.t('common.back')}</button>
                </div>
            </form>
            {/if}
        </Card>
    </div>
</div>
