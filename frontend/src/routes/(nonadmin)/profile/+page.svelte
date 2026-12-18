<script>
    import {
        Card,
        Label,
        Input,
        Button,
        Alert,
    } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';
    import { post } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { MIN_PASSWORD, MAX_PASSWORD } from '#lib/utils.js';

    let { data } = $props();

    const i18n = get();

    let user = $derived(data.user);

    let old_password = $state('');
    let new_password = $state('');
    let new_password_confirm = $state('');
    let passwordChanging = $state(false);

    let passwordSuccess = $state(false);
    /** @type {string | null} translated error message */
    let passwordError = $state(null);

    async function handlePasswordSubmit(event) {
        event.preventDefault();
        passwordSuccess = false;
        passwordError = null;

        if (new_password !== new_password_confirm) {
            passwordError = i18n.t('user.password_error_mismatch');
            return;
        }
        if (new_password.length < MIN_PASSWORD || new_password.length > MAX_PASSWORD) {
            passwordError = i18n.t('user.password_error_length', { min: MIN_PASSWORD });
            return;
        }

        passwordChanging = true;
        const response = await post('password', { old_password, new_password });
        passwordChanging = false;

        if (response.ok) {
            passwordSuccess = true;
            old_password = '';
            new_password = '';
            new_password_confirm = '';
        } else if (response.status === 401) {
            passwordError = i18n.t('user.password_error_old');
        } else {
            passwordError = errorText(i18n, response.data?.error, 'user.password_error_failed', response.status);
        }
    }
</script>

<div class="grid gap-4 p-4 w-full">

<Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
    <h1>{i18n.t('common.profile')}</h1>
    <div class="grid gap-6 md:grid-cols-3 mb-6">
        <div class="grid gap-2">
            <Label>{i18n.t('user.username')}</Label>
            <Input value={user.username} disabled />
        </div>
        <div class="grid gap-2">
            <Label>{i18n.t('user.name')}</Label>
            <Input value={user.profile.name} disabled />
        </div>
        {#if user.guestinfo}
            <div class="grid gap-2">
                <Label>{i18n.t('user.institute')}</Label>
                <Input value={user.guestinfo.institute} disabled />
            </div>
        {/if}
        <div class="grid gap-2">
            <Label>{i18n.t('user.email')}</Label>
            <Input value={user.email} disabled />
        </div>
    </div>
</Card>
<Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
    <h1>{i18n.t('user.vpn_info')}</h1>
    <div>
        {#if user.vpn}
        <span>{i18n.t('user.vpn.qr_set')}</span>
        {:else}
        <span>{i18n.t('user.vpn_not_assigned')}</span>
        {/if}
    </div>
</Card>

{#if user.linux || user.is_guest}
<Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
    <h1>{i18n.t('user.password_change')}</h1>
    <p class="text-gray-600 mb-4">{i18n.t(user.is_guest && !user.linux ? 'user.password_change_description_guest' : 'user.password_change_description')}</p>

    <form onsubmit={handlePasswordSubmit}>
        <div class="grid gap-4">
            <div class="grid gap-2">
                <Label for="old_password">{i18n.t('user.old_password')}</Label>
                <Input type="password" id="old_password" name="old_password" bind:value={old_password} autocomplete="current-password" required />
            </div>
            <div class="grid gap-2">
                <Label for="new_password">{i18n.t('user.new_password')}</Label>
                <Input type="password" id="new_password" name="new_password" bind:value={new_password} autocomplete="new-password" minlength={MIN_PASSWORD} maxlength={MAX_PASSWORD} required />
                <p class="text-sm text-gray-500">{i18n.t('user.password_hint', { min: MIN_PASSWORD })}</p>
            </div>
            <div class="grid gap-2">
                <Label for="new_password_confirm">{i18n.t('user.new_password_confirm')}</Label>
                <Input type="password" id="new_password_confirm" name="new_password_confirm" bind:value={new_password_confirm} autocomplete="new-password" required />
            </div>

            {#if passwordError}
            {#key passwordError}
            <Alert color="red" dismissable>{passwordError}</Alert>
            {/key}
            {/if}

            {#if passwordSuccess}
            <Alert color="green">{i18n.t('user.password_changed_success')}</Alert>
            {/if}

            <div>
                {#if passwordChanging}
                    <Button color="blue" disabled>{i18n.t('user.changing_password')}</Button>
                {:else}
                    <Button type="submit" color="blue">{i18n.t('user.change_password')}</Button>
                {/if}
            </div>
        </div>
    </form>
</Card>
{/if}

</div>