<script>
    /*
        Admin panel accounts: dedicated logins of this panel, separate from portal users (no LDAP
        entry, no Linux account, no VPN/SSO). TOTP is mandatory and set up at the first login;
        a password reset also resets the TOTP enrollment.
    */
    import {
        Card,
        Table,
        TableHead,
        TableHeadCell,
        TableBody,
        TableBodyRow,
        TableBodyCell,
        Modal,
        Label,
        Input,
        Button,
        Alert,
        Icon,
    } from '#lib/components/ui/index.js';
    import { onMount } from 'svelte';
    import GroupSelector from '#lib/components/GroupSelector.svelte';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post, del, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { formatDate, ADMIN_USERNAME_RE, MIN_PASSWORD, MAX_PASSWORD } from '#lib/utils.js';

    /** @type {{ data: any }} */
    let { data } = $props();

    const i18n = get();

    /** @type {any[] | null} */
    let accounts = $state(null);
    /** @type {string | null} translated error message */
    let listError = $state(null);

    // create / edit modal
    let accountModal = $state(false);
    /** @type {number | null} pk of the edited account, null when creating */
    let editPk = $state(null);
    let editUsername = $state('');
    let editName = $state('');
    let editPassword = $state('');
    let editPasswordConfirm = $state('');
    let editSuperuser = $state(false);
    /** 'admin': every group; 'group': the groups in `editGroups` */
    let editRole = $state('admin');
    /** @type {string[]} */
    let editGroups = $state([]);
    let editNew = $state(true);
    /** @type {any[]} */
    let allGroups = $state([]);
    /** @type {any} */
    let removeTarget = $state(null);
    let removeModal = $state(false);
    /** @type {string | null} */
    let formError = $state(null);
    let saving = $state(false);

    // confirmations
    /** @type {any} */
    let disableTarget = $state(null);
    let disableModal = $state(false);
    /** @type {any} */
    let resetTarget = $state(null);
    let resetModal = $state(false);

    // a temporary password is shown only once
    let tempModal = $state(false);
    let tempUsername = $state('');
    let tempPassword = $state('');
    let tempCopied = $state(false);

    // pk of the logged-in admin account (`/api/admin/me`)
    let me = $derived(data.admin?.pk ?? null);
    /** superusers manage all accounts; other admins see and edit only their own */
    let superuser = $derived(data.admin?.is_superuser === true);
    /** passwords of other accounts change only through a reset */
    let editLdap = $state('');
    /** linked accounts use the LDAP password of that user: no own password */
    let ownPassword = $derived((editPk === null || editPk === me) && editLdap.trim() === '');

    onMount(async () => {
        await refresh();
        if (superuser) {
            const r = await apiGet('groups');
            if (r.ok && Array.isArray(r.data)) allGroups = r.data;
        }
    });

    async function refresh() {
        const response = await apiGet('admin/accounts');
        if (response.ok && Array.isArray(response.data)) {
            accounts = response.data;
            listError = null;
        } else {
            accounts = accounts ?? [];
            listError = errorText(i18n, response.data?.error, 'admin.accounts.load_failed', response.status);
        }
    }

    function openCreate() {
        editPk = null;
        editUsername = '';
        editName = '';
        editPassword = '';
        editPasswordConfirm = '';
        editSuperuser = false;
        editLdap = '';
        editRole = 'admin';
        editGroups = [];
        editNew = true;
        formError = null;
        accountModal = true;
    }

    function openEdit(account) {
        editPk = account.pk;
        editUsername = account.username;
        editName = account.name ?? '';
        editPassword = '';
        editPasswordConfirm = '';
        editSuperuser = account.is_superuser === true;
        editLdap = account.ldap_user ?? '';
        editRole = account.role ?? 'admin';
        editGroups = [...(account.groups ?? [])];
        editNew = false;
        formError = null;
        accountModal = true;
    }

    /** @param {SubmitEvent} event */
    async function handleSubmit(event) {
        event.preventDefault();
        formError = null;
        const creating = editPk === null;

        if (editRole === 'group') {
            if (!editLdap.trim()) {
                formError = i18n.t('admin.accounts.error_ldap_user');
                return;
            }
            if (editGroups.length === 0) {
                formError = i18n.t('admin.accounts.error_groups');
                return;
            }
            saving = true;
            const r = await post('groupadmin', { linux_username: editLdap.trim(), group_names: editGroups.join(',') });
            saving = false;
            if (!r.ok) {
                formError = errorText(i18n, r.data?.error, 'admin.accounts.error', r.status);
                return;
            }
            accountModal = false;
            refresh();
            return;
        }

        if (!ADMIN_USERNAME_RE.test(editUsername)) {
            formError = i18n.t('admin.accounts.error_username');
            return;
        }
        if (!editName.trim()) {
            formError = i18n.t('admin.accounts.error_name');
            return;
        }
        // a new account needs a password; on edit (own account only) an empty password means "unchanged"
        if ((creating && ownPassword) || (ownPassword && editPassword !== '')) {
            if (editPassword.length < MIN_PASSWORD || editPassword.length > MAX_PASSWORD) {
                formError = i18n.t('admin.accounts.error_password_length', { min: MIN_PASSWORD });
                return;
            }
            if (editPassword !== editPasswordConfirm) {
                formError = i18n.t('admin.accounts.error_password_mismatch');
                return;
            }
        }

        /** @type {Record<string, any>} */
        const body = { username: editUsername, name: editName.trim() };
        if (!creating) body.pk = editPk;
        if (ownPassword && editPassword !== '') body.password = editPassword;
        // the role: superusers set it for other accounts (never their own)
        if (superuser && editPk !== me) body.is_superuser = editSuperuser;
        if (superuser) body.ldap_user = editLdap.trim();

        saving = true;
        const response = await post('admin/account', body);
        saving = false;
        if (!response.ok) {
            formError = errorText(i18n, response.data?.error, 'admin.accounts.error', response.status);
            return;
        }
        editPassword = '';
        editPasswordConfirm = '';
        accountModal = false;
        refresh();
    }

    async function confirmRemove() {
        const account = removeTarget;
        removeTarget = null;
        if (!account) return;
        const r = await del(`groupadmin${qs({ linux_username: account.ldap_user })}`);
        if (!r.ok) listError = errorText(i18n, r.data?.error, 'admin.accounts.error', r.status);
        refresh();
    }

    async function confirmDisable() {
        const account = disableTarget;
        disableTarget = null;
        if (!account) return;
        const response = await post('admin/account/disable', { pk: account.pk, disabled: !account.disabled });
        if (!response.ok) {
            listError = errorText(i18n, response.data?.error, 'admin.accounts.error', response.status);
        }
        refresh();
    }

    async function confirmReset() {
        const account = resetTarget;
        resetTarget = null;
        if (!account) return;
        const response = await post('admin/account/reset', { pk: account.pk });
        if (response.ok && typeof response.data?.temp_password === 'string') {
            tempUsername = account.username;
            tempPassword = response.data.temp_password;
            tempCopied = false;
            tempModal = true;
        } else {
            listError = errorText(i18n, response.data?.error, 'admin.accounts.error', response.status);
        }
        refresh();
    }

    async function copyTemp() {
        try {
            await navigator.clipboard.writeText(tempPassword);
            tempCopied = true;
        } catch {
            // clipboard not available: the password is selectable in the box
        }
    }

    function closeTemp() {
        tempModal = false;
        tempPassword = '';
    }
</script>

<Modal bind:open={accountModal} size="sm" autoclose={false} class="w-full">
    <form id="account-form" class="space-y-4" onsubmit={handleSubmit}>
        <h3 class="mb-4 text-xl font-medium text-gray-900">{i18n.t(editNew ? 'admin.accounts.add_title' : 'admin.accounts.edit_title')}</h3>
        {#if superuser && editNew}
        <div class="flex gap-4">
            <Label class="flex items-center gap-2"><input type="radio" bind:group={editRole} value="admin" class="h-4 w-4" />{i18n.t('admin.accounts.role_admin')}</Label>
            <Label class="flex items-center gap-2"><input type="radio" bind:group={editRole} value="group" class="h-4 w-4" />{i18n.t('admin.accounts.role_group')}</Label>
        </div>
        {/if}
        {#if editRole === 'group'}
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.accounts.ldap_user')}</span>
            <Input type="text" name="ldap_user" bind:value={editLdap} required disabled={!editNew} autocomplete="off" />
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.accounts.scope')}</span>
            <GroupSelector groups={allGroups} bind:selected={editGroups} />
        </Label>
        {:else}
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.accounts.username')}</span>
            <Input type="text" name="username" bind:value={editUsername} required autocomplete="off" />
            <span class="text-xs text-gray-500">{i18n.t('admin.accounts.username_hint')}</span>
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.accounts.name')}</span>
            <Input type="text" name="name" bind:value={editName} required />
        </Label>
        {#if superuser}
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.accounts.ldap_user')}</span>
            <Input type="text" name="ldap_user" bind:value={editLdap} autocomplete="off" />
        </Label>
        {/if}
        {#if editLdap.trim() !== ''}
        {:else if ownPassword}
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.accounts.password')}</span>
            <Input type="password" name="password" bind:value={editPassword} required={editPk === null} autocomplete="new-password" />
            <span class="text-xs text-gray-500">{i18n.t(editPk === null ? 'admin.accounts.password_hint' : 'admin.accounts.password_hint_edit', { min: MIN_PASSWORD })}</span>
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.accounts.password_confirm')}</span>
            <Input type="password" name="password_confirm" bind:value={editPasswordConfirm} required={editPk === null || editPassword !== ''} autocomplete="new-password" />
        </Label>
        {:else}
        <p class="text-xs text-gray-500">{i18n.t('admin.accounts.password_other_note')}</p>
        {/if}
        {#if superuser && editPk !== me}
        <Label class="flex items-start gap-2">
            <input type="checkbox" bind:checked={editSuperuser} class="mt-0.5 h-4 w-4 rounded border-gray-300" />
            <span>
                <span class="block">{i18n.t('admin.accounts.superuser')}</span>
            </span>
        </Label>
        {/if}
        {#if editPk === null}
        <p class="text-xs text-gray-500">{i18n.t('admin.accounts.mfa_note')}</p>
        {/if}
        {/if}
        {#if formError}
        {#key formError}
        <Alert color="red" dismissable>{formError}</Alert>
        {/key}
        {/if}
    </form>
    {#snippet footer()}
        <Button color="blue" type="submit" form="account-form" disabled={saving}>{editPk === null ? i18n.t('common.add') : i18n.t('common.save')}</Button>
        <Button color="alternative" onclick={() => accountModal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<Modal bind:open={tempModal} size="sm" autoclose={false} dismissable={false}>
    <h3 class="mb-4 text-xl font-medium text-gray-900">{i18n.t('admin.accounts.temp_password')}: {tempUsername}</h3>
    <Alert color="yellow" class="mb-4">{i18n.t('admin.accounts.temp_password_once')}</Alert>
    <code class="block w-full p-3 text-sm bg-gray-100 rounded-lg break-all select-all">{tempPassword}</code>
    {#if tempCopied}
    <p class="text-sm text-green-700">{i18n.t('admin.accounts.copied')}</p>
    {/if}
    {#snippet footer()}
        <Button color="blue" onclick={copyTemp}>{i18n.t('common.copy')}</Button>
        <Button color="alternative" onclick={closeTemp}>{i18n.t('common.close')}</Button>
    {/snippet}
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={disableModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12" />
        <h3 class="mb-5 text-lg font-normal text-gray-500">
            {i18n.t(disableTarget?.disabled ? 'admin.accounts.enable_confirm' : 'admin.accounts.disable_confirm', { username: disableTarget?.username ?? '' })}
        </h3>
        <Button color="red" onclick={confirmDisable}>{i18n.t('common.yes')}</Button>
        <Button color="alternative" onclick={() => disableTarget = null}>{i18n.t('common.no')}</Button>
    </div>
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={removeModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12" />
        <h3 class="mb-5 text-lg font-normal text-gray-500">{i18n.t('admin.accounts.remove_group_confirm', { username: removeTarget?.username ?? '' })}</h3>
        <Button color="red" onclick={confirmRemove}>{i18n.t('common.yes')}</Button>
        <Button color="alternative" onclick={() => removeTarget = null}>{i18n.t('common.no')}</Button>
    </div>
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={resetModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12" />
        <h3 class="mb-5 text-lg font-normal text-gray-500">{i18n.t('admin.accounts.reset_confirm', { username: resetTarget?.username ?? '' })}</h3>
        <Button color="red" onclick={confirmReset}>{i18n.t('common.yes')}</Button>
        <Button color="alternative" onclick={() => resetTarget = null}>{i18n.t('common.no')}</Button>
    </div>
</Modal>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <div class="flex justify-between">
            <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('admin.menu.accounts')}</h5>
            {#if superuser}
            <Button class="h-10 w-10" size="xs" color="blue" onclick={openCreate} aria-label={i18n.t('common.add')}><Icon name="plus" /></Button>
            {/if}
        </div>
        {#if listError}
        {#key listError}
        <Alert color="red" class="mb-4" dismissable>{listError}</Alert>
        {/key}
        {/if}
        <Table class="text-center">
            <TableHead>
                <TableHeadCell>{i18n.t('admin.accounts.username')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.accounts.name')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.accounts.role')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.accounts.status')}</TableHeadCell>
                <TableHeadCell>TOTP</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.accounts.created_at')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.accounts.last_login_at')}</TableHeadCell>
                <TableHeadCell width="130px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !accounts}
                <TableBodyRow>
                    <TableBodyCell colspan="8" class="text-center">{i18n.t('admin.accounts.loading')}</TableBodyCell>
                </TableBodyRow>
                {:else if accounts.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="8" class="text-center">{i18n.t('common.no_items')}</TableBodyCell>
                </TableBodyRow>
                {:else}
                {#each accounts as account (account.pk ?? `pending:${account.username}`)}
                <TableBodyRow>
                    <TableBodyCell>
                        {account.username}
                        {#if account.pk === me}<span class="ms-1 text-xs text-gray-400">({i18n.t('admin.accounts.you')})</span>{/if}
                    </TableBodyCell>
                    <TableBodyCell>{account.name}</TableBodyCell>
                    <TableBodyCell class="whitespace-normal">
                        {#if account.role === 'group'}
                        <span class="rounded-sm bg-indigo-100 px-2 py-0.5 text-xs font-medium text-indigo-800">{i18n.t('admin.accounts.role_group')}</span>
                        <div class="mt-1 flex flex-wrap justify-center gap-1">
                            {#each account.groups ?? [] as g (g)}
                            <span class="rounded bg-gray-100 px-2 py-0.5 text-xs text-gray-700">{g}</span>
                            {/each}
                        </div>
                        {:else}
                        <span class="rounded-sm bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-800">{i18n.t('admin.accounts.role_admin')}</span>
                        {/if}
                    </TableBodyCell>
                    <TableBodyCell>
                        <div class="flex flex-wrap justify-center gap-1">
                        {#if account.is_superuser}
                        <span class="rounded-sm bg-purple-100 px-2 py-0.5 text-xs font-medium text-purple-800">{i18n.t('admin.accounts.superuser')}</span>
                        {/if}
                        {#if account.pk === null}
                        <span class="rounded-sm bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-700">{i18n.t('admin.accounts.not_logged_in')}</span>
                        {:else if account.disabled}
                        <span class="rounded-sm bg-red-100 px-2 py-0.5 text-xs font-medium text-red-800">{i18n.t('admin.accounts.disabled')}</span>
                        {:else}
                        <span class="rounded-sm bg-green-100 px-2 py-0.5 text-xs font-medium text-green-800">{i18n.t('admin.accounts.active')}</span>
                        {/if}
                        {#if account.locked}
                        <span class="rounded-sm bg-yellow-100 px-2 py-0.5 text-xs font-medium text-yellow-800">{i18n.t('admin.accounts.locked')}</span>
                        {/if}
                        {#if account.ldap_user}
                        <span class="rounded-sm bg-blue-100 px-2 py-0.5 text-xs font-medium text-blue-800">LDAP: {account.ldap_user}</span>
                        {/if}
                        {#if account.must_change_password && !account.ldap_user}
                        <span class="rounded-sm bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-700">{i18n.t('admin.accounts.must_change_password')}</span>
                        {/if}
                        </div>
                    </TableBodyCell>
                    <TableBodyCell>{account.mfa_enrolled ? '✔' : '✖'}</TableBodyCell>
                    <TableBodyCell class="text-xs">
                        {account.created_at ? formatDate(account.created_at) : '-'}
                        {#if account.created_by}<br><span class="text-gray-400">{i18n.t('admin.accounts.created_by')}: {account.created_by}</span>{/if}
                    </TableBodyCell>
                    <TableBodyCell class="text-xs">{account.last_login_at ? formatDate(account.last_login_at) : '-'}</TableBodyCell>
                    <TableBodyCell>
                        <div class="flex gap-1 justify-center">
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.edit')} aria-label={i18n.t('common.edit')} onclick={() => openEdit(account)}><Icon name="edit" class="w-4 h-4" /></Button>
                            {#if superuser && account.role === 'group'}
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.delete')} aria-label={i18n.t('common.delete')} onclick={() => { removeTarget = account; removeModal = true; }}><Icon name="trash-bin" class="w-4 h-4" /></Button>
                            {/if}
                            {#if superuser && account.pk !== me && account.pk !== null && account.role !== 'group'}
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('admin.accounts.reset')} aria-label={i18n.t('admin.accounts.reset')} onclick={() => { resetTarget = account; resetModal = true; }}><Icon name="key" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0"
                                title={i18n.t(account.disabled ? 'admin.accounts.enable' : 'admin.accounts.disable')}
                                aria-label={i18n.t(account.disabled ? 'admin.accounts.enable' : 'admin.accounts.disable')}
                                onclick={() => { disableTarget = account; disableModal = true; }}>
                                <Icon name={account.disabled ? 'check-plus-circle' : 'ban'} class="w-4 h-4" />
                            </Button>
                            {/if}
                        </div>
                    </TableBodyCell>
                </TableBodyRow>
                {/each}
                {/if}
            </TableBody>
        </Table>
    </Card>
</div>
