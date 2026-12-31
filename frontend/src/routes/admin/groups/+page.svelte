<script>
    import {
        Card,
        TableSearch,
        TableHead,
        TableHeadCell,
        TableBody,
        TableBodyRow,
        TableBodyCell,
        Input,
        Label,
        Button,
        Modal,
        Icon,
        Alert,
    } from '#lib/components/ui/index.js';
    import MemberSelector from '#lib/components/MemberSelector.svelte';
    import { invalidate } from '$app/navigation';
    import { get } from '#lib/translations.js';
    import { post, put, del, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';

    let { data } = $props();

    const i18n = get();

    let groups = $derived(data.groups ?? []);
    let directory = $derived(data.directory ?? []);
    let searchTerm = $state('');
    let filtered = $derived(groups.filter(g => {
        const q = searchTerm.toLowerCase();
        return g.name.toLowerCase().includes(q) || String(g.members ?? '').toLowerCase().includes(q);
    }));
    let nextGid = $derived(groups.length ? Math.max(...groups.map(g => parseInt(g.gid))) + 1 : 1000);

    /** @param {string} csv */
    const split = (csv) => String(csv ?? '').split(',').map(s => s.trim()).filter(Boolean);

    /** @type {string | null} */
    let actionError = $state(null);
    /** @type {string | null} */
    let formError = $state(null);

    let editModal = $state(false);
    /** @type {number | null} */
    let editPk = $state(null);
    let editName = $state('');
    let editGid = $state('');
    /** @type {string[]} */
    let editMembers = $state([]);
    let saving = $state(false);

    let deleteModal = $state(false);
    let deleteTarget = $state(null);

    function openCreate() {
        editPk = null;
        editName = '';
        editGid = String(nextGid);
        editMembers = [];
        formError = null;
        editModal = true;
    }

    function openEdit(g) {
        editPk = Number(g.pk);
        editName = g.name;
        editGid = String(g.gid);
        editMembers = split(g.members);
        formError = null;
        editModal = true;
    }

    /** @param {SubmitEvent} event */
    async function save(event) {
        event.preventDefault();
        formError = null;
        saving = true;
        const body = { name: editName.trim(), gid: Number(editGid), members: editMembers.join(',') };
        const response = editPk === null ? await post('group', body) : await put('group', { pk: editPk, ...body });
        saving = false;
        if (!response.ok) {
            formError = errorText(i18n, response.data?.error, 'admin.groups.error', response.status);
            return;
        }
        editModal = false;
        invalidate('app:groups');
    }

    async function confirmDelete() {
        if (!deleteTarget) return;
        const response = await del(`group${qs({ pk: deleteTarget.pk })}`);
        deleteTarget = null;
        actionError = response.ok ? null : errorText(i18n, response.data?.error, 'admin.groups.error', response.status);
        if (response.ok) invalidate('app:groups');
    }
</script>

<Modal bind:open={editModal} size="md" autoclose={false} class="w-full">
    <form id="group-form" class="space-y-4" onsubmit={save}>
        <h3 class="mb-4 text-xl font-medium text-gray-900">{editPk === null ? i18n.t('admin.groups.add') : editName}</h3>
        <div class="flex gap-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('common.group_name')}</span>
                <Input type="text" name="name" bind:value={editName} required autocomplete="off" />
            </Label>
            <Label class="space-y-2" style="min-width:120px">
                <span>GID</span>
                <Input type="number" name="gid" bind:value={editGid} required />
            </Label>
        </div>
        <Label class="w-full space-y-2">
            <span>{i18n.t('common.members')} ({editMembers.length})</span>
            <MemberSelector users={directory} bind:selected={editMembers} />
        </Label>
        {#if formError}
        {#key formError}
        <Alert color="red" dismissable>{formError}</Alert>
        {/key}
        {/if}
    </form>
    {#snippet footer()}
        <Button color="blue" type="submit" form="group-form" disabled={saving}>{editPk === null ? i18n.t('common.add') : i18n.t('common.save')}</Button>
        <Button color="alternative" onclick={() => editModal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={deleteModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12" />
        <h3 class="mb-5 text-lg font-normal text-gray-500">{i18n.t('common.confirm_delete')} ({deleteTarget?.name ?? ''})</h3>
        <Button color="red" onclick={confirmDelete}>{i18n.t('common.yes')}</Button>
        <Button color="alternative" onclick={() => (deleteTarget = null)}>{i18n.t('common.no')}</Button>
    </div>
</Modal>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    {#if actionError}
    {#key actionError}
    <Alert color="red" dismissable>{actionError}</Alert>
    {/key}
    {/if}
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <div class="flex justify-between mb-4">
            <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('common.group_manage')}</h5>
            <Button class="h-10 w-10" size="xs" color="blue" aria-label={i18n.t('admin.groups.add')} onclick={openCreate}><Icon name="plus" /></Button>
        </div>
        <TableSearch placeholder={i18n.t('common.search_group_name')} hoverable={true} bind:inputValue={searchTerm}>
            <TableHead>
                <TableHeadCell width="15%">{i18n.t('common.group_name')}</TableHeadCell>
                <TableHeadCell width="10%">GID</TableHeadCell>
                <TableHeadCell>{i18n.t('common.members')}</TableHeadCell>
                <TableHeadCell width="100px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if filtered.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="4" class="text-center">{i18n.t('common.no_groups')}</TableBodyCell>
                </TableBodyRow>
                {/if}
                {#each filtered as g (g.pk)}
                <TableBodyRow>
                    <TableBodyCell class="font-medium text-gray-900">{g.name}</TableBodyCell>
                    <TableBodyCell>{g.gid}</TableBodyCell>
                    <TableBodyCell class="whitespace-normal">
                        <div class="flex flex-wrap gap-1">
                            {#each split(g.members) as m (m)}
                            <span class="rounded bg-gray-100 px-2 py-0.5 text-xs text-gray-700">{m}</span>
                            {/each}
                        </div>
                    </TableBodyCell>
                    <TableBodyCell>
                        <div class="flex gap-1 justify-center">
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.edit')} aria-label={i18n.t('common.edit')} onclick={() => openEdit(g)}><Icon name="edit" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.delete')} aria-label={i18n.t('common.delete')} onclick={() => { deleteTarget = g; deleteModal = true; }}><Icon name="trash-bin" class="w-4 h-4" /></Button>
                        </div>
                    </TableBodyCell>
                </TableBodyRow>
                {/each}
            </TableBody>
        </TableSearch>
    </Card>
</div>
