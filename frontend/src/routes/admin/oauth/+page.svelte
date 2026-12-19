<script>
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
        Textarea,
        Checkbox,
        Button,
        Alert,
        Icon,
    } from '#lib/components/ui/index.js';
    import GroupSelector from '#lib/components/GroupSelector.svelte';
    import MultiSelect from '#lib/components/MultiSelect.svelte';
    import ApiScopes from './ApiScopes.svelte';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post, put, del, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { formatDate } from '#lib/utils.js';

    import { onMount } from 'svelte';

    const i18n = get();

    /** @type {any[] | null} */
    let clients = $state(null);
    let allGroups = $state([]);
    /** @type {any[] | null} */
    let scopes = $state(null);

    // create / edit modal
    let clientModal = $state(false);
    let editing = $state(false);
    let editId = $state(null);
    let editName = $state('');
    let editRedirectUris = $state('');
    let editLogoutUris = $state('');
    let editPublic = $state(false);
    let editRequireMfa = $state(false);
    let editSkipConsent = $state(false);
    let editGroups = $state([]);
    let editScopes = $state([]);
    /** @type {string | null} translated error message */
    let formError = $state(null);
    let saving = $state(false);

    // a client secret is shown only once (after creating a client or rotating its secret)
    let secretModal = $state(false);
    let secretClient = $state('');
    let secretValue = $state('');
    let secretCopied = $state(false);

    let deleteModal = $state(false);
    let deleteTarget = $state(null);
    let rotateModal = $state(false);
    let rotateTarget = $state(null);
    /** @type {string | null} */
    let listError = $state(null);

    onMount(() => {
        refresh();
        refreshGroups();
    });

    async function refresh() {
        const response = await apiGet('oauth/clients');
        if (response.ok) {
            clients = response.data;
            listError = null;
        } else {
            clients = clients ?? [];
            listError = errorText(i18n, response.data?.error, 'admin.oauth.load_failed', response.status);
        }
    }

    async function refreshGroups() {
        const response = await apiGet('groups');
        if (response.ok) allGroups = response.data;
    }

    const lines = (/** @type {string} */ text) => text.split('\n').map((l) => l.trim()).filter(Boolean);

    /** every URI must be an absolute http(s) URL without a fragment */
    function validUris(/** @type {string[]} */ uris) {
        return uris.every((uri) => {
            try {
                const url = new URL(uri);
                return (url.protocol === 'https:' || url.protocol === 'http:') && !url.hash;
            } catch {
                return false;
            }
        });
    }

    function openCreate() {
        editing = false;
        editId = null;
        editName = '';
        editRedirectUris = '';
        editLogoutUris = '';
        editPublic = false;
        editRequireMfa = false;
        editSkipConsent = false;
        editGroups = [];
        editScopes = [];
        formError = null;
        clientModal = true;
    }

    function openEdit(client) {
        editing = true;
        editId = client.id;
        editName = client.name;
        editRedirectUris = (client.redirect_uris ?? []).join('\n');
        editLogoutUris = (client.post_logout_redirect_uris ?? []).join('\n');
        editPublic = !!client.is_public;
        editRequireMfa = !!client.require_mfa;
        editSkipConsent = !!client.skip_consent;
        editGroups = client.allowed_groups ? [...client.allowed_groups] : [];
        editScopes = [...(client.api_scopes ?? [])];
        formError = null;
        clientModal = true;
    }

    function showSecret(name, secret) {
        secretClient = name;
        secretValue = secret;
        secretCopied = false;
        secretModal = true;
    }

    async function copySecret() {
        try {
            await navigator.clipboard.writeText(secretValue);
            secretCopied = true;
        } catch {
            // clipboard not available: the secret is selectable in the box
        }
    }

    function closeSecret() {
        secretModal = false;
        secretValue = '';
    }

    async function handleSubmit(event) {
        event.preventDefault();
        formError = null;

        const redirect_uris = lines(editRedirectUris);
        const post_logout_redirect_uris = lines(editLogoutUris);
        if (!editName.trim() || redirect_uris.length === 0) {
            formError = i18n.t('admin.oauth.error_required');
            return;
        }
        if (!validUris(redirect_uris) || !validUris(post_logout_redirect_uris)) {
            formError = i18n.t('admin.oauth.error_uri');
            return;
        }

        const body = {
            name: editName.trim(),
            redirect_uris,
            post_logout_redirect_uris,
            is_public: editPublic,
            require_mfa: editRequireMfa,
            skip_consent: editSkipConsent,
            allowed_groups: editGroups,
            api_scopes: editScopes,
        };

        saving = true;
        const response = editing ? await put('oauth/clients', { id: editId, ...body }) : await post('oauth/clients', body);
        saving = false;

        if (!response.ok) {
            formError = errorText(i18n, response.data?.error, 'admin.oauth.error', response.status);
            return;
        }
        clientModal = false;
        refresh();
        // the secret of a new confidential client is returned exactly once
        if (!editing && response.data?.client_secret) {
            showSecret(body.name, response.data.client_secret);
        }
    }

    async function confirmDelete() {
        const client = deleteTarget;
        deleteTarget = null;
        if (!client) return;
        const response = await del(`oauth/clients${qs({ id: client.id })}`);
        if (!response.ok) {
            listError = errorText(i18n, response.data?.error, 'admin.oauth.error', response.status);
        }
        refresh();
    }

    async function confirmRotate() {
        const client = rotateTarget;
        rotateTarget = null;
        if (!client) return;
        const response = await post('oauth/clients/rotate-secret', { id: client.id });
        if (response.ok && response.data?.client_secret) {
            showSecret(client.name, response.data.client_secret);
        } else {
            listError = errorText(i18n, response.data?.error, 'admin.oauth.error', response.status);
        }
    }
</script>

<Modal bind:open={clientModal} size="md" autoclose={false} class="w-full">
    <form id="client-form" class="space-y-4" onsubmit={handleSubmit}>
        <h3 class="mb-4 text-xl font-medium text-gray-900 dark:text-white">{i18n.t(editing ? 'admin.oauth.edit_title' : 'admin.oauth.add_title')}</h3>
        <Label class="w-full space-y-2">
            <span>{i18n.t('user.name')}</span>
            <Input type="text" name="name" bind:value={editName} placeholder="Wiki" required />
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.oauth.redirect_uris')}</span>
            <Textarea rows="3" name="redirect_uris" bind:value={editRedirectUris} placeholder="https://app.example.com/callback" required />
            <span class="text-xs text-gray-500">{i18n.t('admin.oauth.redirect_uris_hint')}</span>
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.oauth.logout_uris')}</span>
            <Textarea rows="2" name="post_logout_redirect_uris" bind:value={editLogoutUris} placeholder="https://app.example.com/" />
        </Label>
        <div class="grid gap-2">
            <label class="flex items-center text-sm text-gray-700">
                <Checkbox bind:checked={editPublic} disabled={editing} />
                {i18n.t('admin.oauth.is_public')}
            </label>
            <span class="text-xs text-gray-500">{i18n.t('admin.oauth.is_public_hint')}</span>
            <label class="flex items-center text-sm text-gray-700">
                <Checkbox bind:checked={editRequireMfa} />
                {i18n.t('admin.oauth.require_mfa')}
            </label>
            <label class="flex items-center text-sm text-gray-700">
                <Checkbox bind:checked={editSkipConsent} />
                {i18n.t('admin.oauth.skip_consent')}
            </label>
        </div>
        <div>
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.allowed_groups_hint')}</span>
                <GroupSelector groups={allGroups} bind:selected={editGroups} />
            </Label>
        </div>
        {#if scopes?.length}
        <div>
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.oauth.api_scopes')}</span>
                <MultiSelect items={scopes} bind:selected={editScopes} labelKey="name" valueKey="scope" placeholder={i18n.t('admin.oauth.api_scopes')} emptyText={i18n.t('admin.oauth.scope_none')} />
            </Label>
        </div>
        {/if}
        <div class="mb-5">
            {#if formError}
            {#key formError}
            <Alert color="red" dismissable>{formError}</Alert>
            {/key}
            {/if}
        </div>
    </form>
    {#snippet footer()}
        <Button color="blue" type="submit" form="client-form" disabled={saving}>{editing ? i18n.t('admin.servers.submit_edit') : i18n.t('common.add')}</Button>
        <Button color="alternative" onclick={() => clientModal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<Modal bind:open={secretModal} size="sm" autoclose={false} dismissable={false}>
    <h3 class="mb-4 text-xl font-medium text-gray-900 dark:text-white">{i18n.t('admin.oauth.client_secret')}: {secretClient}</h3>
    <Alert color="yellow" class="mb-4">{i18n.t('admin.oauth.secret_once')}</Alert>
    <code class="block w-full p-3 text-sm bg-gray-100 dark:bg-gray-800 rounded-lg break-all select-all">{secretValue}</code>
    {#if secretCopied}
    <p class="text-sm text-green-700">{i18n.t('admin.servers.api_key_copied')}</p>
    {/if}
    {#snippet footer()}
        <Button color="blue" onclick={copySecret}>{i18n.t('common.copy')}</Button>
        <Button color="alternative" onclick={closeSecret}>{i18n.t('user.close')}</Button>
    {/snippet}
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={deleteModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12 dark:text-gray-200" />
        <h3 class="mb-5 text-lg font-normal text-gray-500 dark:text-gray-400">{i18n.t('admin.oauth.delete_confirm', { name: deleteTarget?.name ?? '' })}</h3>
        <Button color="red" onclick={confirmDelete}>{i18n.t('common.yes')}</Button>
        <Button color="alternative" onclick={() => deleteTarget = null}>{i18n.t('common.no')}</Button>
    </div>
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={rotateModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12 dark:text-gray-200" />
        <h3 class="mb-5 text-lg font-normal text-gray-500 dark:text-gray-400">{i18n.t('admin.oauth.rotate_confirm', { name: rotateTarget?.name ?? '' })}</h3>
        <Button color="red" onclick={confirmRotate}>{i18n.t('common.yes')}</Button>
        <Button color="alternative" onclick={() => rotateTarget = null}>{i18n.t('common.no')}</Button>
    </div>
</Modal>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <div class="flex justify-between">
            <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t('admin.oauth.title')}</h5>
            <Button class="h-10 w-10" size="xs" color="blue" onclick={openCreate} aria-label={i18n.t('common.add')}><Icon name="plus" /></Button>
        </div>
        <p class="mb-4 text-sm">{i18n.t('admin.oauth.description')}</p>
        {#if listError}
        {#key listError}
        <Alert color="red" class="mb-4" dismissable>{listError}</Alert>
        {/key}
        {/if}
        <Table class="text-center">
            <TableHead>
                <TableHeadCell>{i18n.t('user.name')}</TableHeadCell>
                <TableHeadCell>Client ID</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.oauth.redirect_uris')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.oauth.type')}</TableHeadCell>
                <TableHeadCell>MFA</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.oauth.skip_consent_short')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.allowed_groups')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.oauth.api_scopes')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.oauth.created')}</TableHeadCell>
                <TableHeadCell width="130px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !clients}
                <TableBodyRow>
                    <TableBodyCell colspan="10" class="text-center">{i18n.t('admin.oauth.loading')}</TableBodyCell>
                </TableBodyRow>
                {:else if clients.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="10" class="text-center">{i18n.t('admin.oauth.none')}</TableBodyCell>
                </TableBodyRow>
                {:else}
                {#each clients as client (client.id)}
                <TableBodyRow>
                    <TableBodyCell>{client.name}</TableBodyCell>
                    <TableBodyCell><code class="text-xs break-all">{client.client_id}</code></TableBodyCell>
                    <TableBodyCell class="text-xs break-all">{(client.redirect_uris ?? []).join(', ')}</TableBodyCell>
                    <TableBodyCell>{client.is_public ? i18n.t('admin.oauth.public') : i18n.t('admin.oauth.confidential')}{client.self_registered ? ` (${i18n.t('admin.oauth.self_registration_short')})` : ''}</TableBodyCell>
                    <TableBodyCell>{client.require_mfa ? '✔' : '✖'}</TableBodyCell>
                    <TableBodyCell>{client.skip_consent ? '✔' : '✖'}</TableBodyCell>
                    <TableBodyCell>{client.allowed_groups && client.allowed_groups.length > 0 ? client.allowed_groups.join(', ') : i18n.t('common.all')}</TableBodyCell>
                    <TableBodyCell>{(client.api_scopes ?? []).join(', ') || '-'}</TableBodyCell>
                    <TableBodyCell class="text-xs">{client.created_at ? formatDate(client.created_at) : '-'}</TableBodyCell>
                    <TableBodyCell>
                        <div class="flex gap-1 justify-center">
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.edit')} aria-label={i18n.t('common.edit')} onclick={() => openEdit(client)}><Icon name="edit" class="w-4 h-4" /></Button>
                            {#if !client.is_public}
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('admin.oauth.rotate_secret')} aria-label={i18n.t('admin.oauth.rotate_secret')} onclick={() => { rotateTarget = client; rotateModal = true; }}><Icon name="key" class="w-4 h-4" /></Button>
                            {/if}
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.delete')} aria-label={i18n.t('common.delete')} onclick={() => { deleteTarget = client; deleteModal = true; }}><Icon name="trash-bin" class="w-4 h-4" /></Button>
                        </div>
                    </TableBodyCell>
                </TableBodyRow>
                {/each}
                {/if}
            </TableBody>
        </Table>
    </Card>
    <ApiScopes bind:scopes groups={allGroups} ondelete={refresh} />
</div>
