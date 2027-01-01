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
        Checkbox,
        Button,
        Alert,
        Icon,
    } from '#lib/components/ui/index.js';
    import GroupSelector from '#lib/components/GroupSelector.svelte';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post, put, del, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';

    import { onMount } from 'svelte';

    /** @type {{ scopes: any[] | null, groups: any[], ondelete: () => void }} */
    let { scopes = $bindable(null), groups, ondelete } = $props();

    const i18n = get();

    let modal = $state(false);
    let editId = $state(null);
    let editScope = $state('');
    let editName = $state('');
    let editAudience = $state('');
    let editGroups = $state([]);
    let editSelfRegistration = $state(false);
    /** 'bearer' | 'oauth2' (fixed once created) */
    let editMode = $state('bearer');
    let editToken = $state('');
    let editLinked = $state(false);
    // an oauth2 API's credentials, shown once
    let credModal = $state(false);
    let credId = $state('');
    let credSecret = $state('');
    /** @type {string | null} */
    let formError = $state(null);
    let saving = $state(false);

    let deleteModal = $state(false);
    let deleteTarget = $state(null);
    /** @type {string | null} */
    let listError = $state(null);

    onMount(refresh);

    async function refresh() {
        const response = await apiGet('oauth/scopes');
        if (response.ok) {
            scopes = response.data;
            listError = null;
        } else {
            scopes = scopes ?? [];
            listError = errorText(i18n, response.data?.error, 'admin.oauth.error', response.status);
        }
    }

    function open(scope) {
        editId = scope?.id ?? null;
        editScope = scope?.scope ?? '';
        editName = scope?.name ?? '';
        editAudience = scope?.audience ?? '';
        editGroups = [...(scope?.allowed_groups ?? [])];
        editSelfRegistration = !!scope?.self_registration;
        editMode = scope?.link_mode ?? 'bearer';
        editToken = '';
        editLinked = !!scope?.linked_at;
        formError = null;
        modal = true;
    }

    async function handleSubmit(event) {
        event.preventDefault();
        formError = null;
        /** @type {Record<string, any>} */
        const body = { name: editName.trim(), audience: editAudience.trim(), allowed_groups: editGroups, self_registration: editSelfRegistration };
        if (!editId) body.link_mode = editMode;
        if (editMode === 'bearer' && editToken.trim()) body.link_token = editToken.trim();
        saving = true;
        const response = editId
            ? await put('oauth/scopes', { id: editId, ...body })
            : await post('oauth/scopes', { scope: editScope.trim(), ...body });
        saving = false;
        if (!response.ok) {
            formError = errorText(i18n, response.data?.error, 'admin.oauth.error', response.status);
            return;
        }
        modal = false;
        editToken = '';
        if (response.data?.resource_client_secret) {
            credId = response.data.resource_client_id;
            credSecret = response.data.resource_client_secret;
            credModal = true;
        }
        refresh();
    }

    async function confirmDelete() {
        const scope = deleteTarget;
        deleteTarget = null;
        if (!scope) return;
        const response = await del(`oauth/scopes${qs({ id: scope.id })}`);
        await refresh();
        if (!response.ok) {
            listError = errorText(i18n, response.data?.error, 'admin.oauth.error', response.status);
        }
        ondelete();
    }
</script>

<Modal bind:open={modal} size="md" autoclose={false} class="w-full">
    <form id="scope-form" class="space-y-4" onsubmit={handleSubmit}>
        <h3 class="mb-4 text-xl font-medium text-gray-900 dark:text-white">{i18n.t(editId ? 'admin.oauth.scope_edit' : 'admin.oauth.scope_add')}</h3>
        <Label class="w-full space-y-2">
            <span>{i18n.t('user.name')}</span>
            <Input type="text" name="name" bind:value={editName} maxlength="100" required />
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.oauth.scope')}</span>
            <Input type="text" name="scope" bind:value={editScope} placeholder="wiki.edit" maxlength="100" disabled={!!editId} required />
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.oauth.audience')}</span>
            <Input type="url" name="audience" bind:value={editAudience} placeholder="https://wiki.example.com/mcp" required />
        </Label>
        <div class="flex gap-4">
            <Label class="flex items-center gap-2"><input type="radio" bind:group={editMode} value="bearer" class="h-4 w-4" disabled={!!editId} />{i18n.t('admin.oauth.link_bearer')}</Label>
            <Label class="flex items-center gap-2"><input type="radio" bind:group={editMode} value="oauth2" class="h-4 w-4" disabled={!!editId} />{i18n.t('admin.oauth.link_oauth2')}</Label>
        </div>
        {#if editMode === 'bearer'}
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.oauth.link_token')}{editId && editLinked ? ` (${i18n.t('admin.oauth.linked')})` : ''}</span>
            <Input type="password" name="link_token" bind:value={editToken} autocomplete="off" required={!editId || !editLinked} />
        </Label>
        {/if}
        <div>
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.allowed_groups_hint')}</span>
                <GroupSelector {groups} bind:selected={editGroups} />
            </Label>
        </div>
        <Label class="flex items-center gap-2">
            <Checkbox bind:checked={editSelfRegistration} />
            {i18n.t('admin.oauth.self_registration')}
        </Label>
        {#if formError}
        {#key formError}
        <Alert color="red" dismissable>{formError}</Alert>
        {/key}
        {/if}
    </form>
    {#snippet footer()}
        <Button color="blue" type="submit" form="scope-form" disabled={saving}>{editId ? i18n.t('admin.servers.submit_edit') : i18n.t('common.add')}</Button>
        <Button color="alternative" onclick={() => modal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<Modal bind:open={credModal} size="sm" autoclose={false} dismissable={false}>
    <h3 class="mb-4 text-xl font-medium text-gray-900">{i18n.t('admin.oauth.link_oauth2')}</h3>
    <Alert color="yellow" class="mb-4">{i18n.t('admin.servers.api_key_once')}</Alert>
    <div class="space-y-2 text-sm">
        <div>client_id <code class="block w-full p-2 bg-gray-100 rounded break-all select-all">{credId}</code></div>
        <div>client_secret <code class="block w-full p-2 bg-gray-100 rounded break-all select-all">{credSecret}</code></div>
    </div>
    {#snippet footer()}
        <Button color="alternative" onclick={() => { credModal = false; credSecret = ''; }}>{i18n.t('common.close')}</Button>
    {/snippet}
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={deleteModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12 dark:text-gray-200" />
        <h3 class="mb-5 text-lg font-normal text-gray-500 dark:text-gray-400">{i18n.t('admin.oauth.scope_delete_confirm', { name: deleteTarget?.name ?? '' })}</h3>
        <Button color="red" onclick={confirmDelete}>{i18n.t('common.yes')}</Button>
        <Button color="alternative" onclick={() => deleteTarget = null}>{i18n.t('common.no')}</Button>
    </div>
</Modal>

<Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
    <div class="flex justify-between">
        <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t('admin.oauth.api_scopes')}</h5>
        <Button class="h-10 w-10" size="xs" color="blue" onclick={() => open(null)} aria-label={i18n.t('common.add')}><Icon name="plus" /></Button>
    </div>
    {#if listError}
    {#key listError}
    <Alert color="red" class="mb-4" dismissable>{listError}</Alert>
    {/key}
    {/if}
    <Table class="text-center">
        <TableHead>
            <TableHeadCell>{i18n.t('user.name')}</TableHeadCell>
            <TableHeadCell>{i18n.t('admin.oauth.scope')}</TableHeadCell>
            <TableHeadCell>{i18n.t('admin.oauth.audience')}</TableHeadCell>
            <TableHeadCell>{i18n.t('admin.allowed_groups')}</TableHeadCell>
            <TableHeadCell>{i18n.t('admin.oauth.link')}</TableHeadCell>
            <TableHeadCell>{i18n.t('admin.oauth.self_registration_short')}</TableHeadCell>
            <TableHeadCell width="100px">{i18n.t('common.actions')}</TableHeadCell>
        </TableHead>
        <TableBody class="divide-y">
            {#if scopes?.length === 0}
            <TableBodyRow>
                <TableBodyCell colspan="7" class="text-center">{i18n.t('admin.oauth.scope_none')}</TableBodyCell>
            </TableBodyRow>
            {/if}
            {#each scopes ?? [] as scope (scope.id)}
            <TableBodyRow>
                <TableBodyCell>{scope.name}</TableBodyCell>
                <TableBodyCell><code class="text-xs break-all">{scope.scope}</code></TableBodyCell>
                <TableBodyCell class="text-xs break-all">{scope.audience}</TableBodyCell>
                <TableBodyCell>{scope.restricted ? (scope.allowed_groups.join(', ') || '-') : i18n.t('common.all')}</TableBodyCell>
                <TableBodyCell class="text-xs">
                    <div>{i18n.t(scope.link_mode === 'oauth2' ? 'admin.oauth.link_oauth2' : 'admin.oauth.link_bearer')}</div>
                    {#if scope.linked_at}
                    <span class="rounded-sm bg-green-100 px-2 py-0.5 font-medium text-green-800">{i18n.t('admin.oauth.linked')}</span>
                    {:else}
                    <span class="rounded-sm bg-red-100 px-2 py-0.5 font-medium text-red-800">{i18n.t('admin.oauth.not_linked')}</span>
                    {/if}
                    {#if scope.resource_client_id}<div class="mt-1 break-all text-gray-400">{scope.resource_client_id}</div>{/if}
                </TableBodyCell>
                <TableBodyCell>{scope.self_registration ? i18n.t('common.yes') : i18n.t('common.no')}</TableBodyCell>
                <TableBodyCell>
                    <div class="flex gap-1 justify-center">
                        <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.edit')} aria-label={i18n.t('common.edit')} onclick={() => open(scope)}><Icon name="edit" class="w-4 h-4" /></Button>
                        <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.delete')} aria-label={i18n.t('common.delete')} onclick={() => { deleteTarget = scope; deleteModal = true; }}><Icon name="trash-bin" class="w-4 h-4" /></Button>
                    </div>
                </TableBodyCell>
            </TableBodyRow>
            {/each}
        </TableBody>
    </Table>
</Card>
