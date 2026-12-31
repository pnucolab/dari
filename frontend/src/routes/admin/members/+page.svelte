<script>
    import {
        Card,
        TableSearch,
        TableHead,
        TableHeadCell,
        TableBody,
        TableBodyRow,
        TableBodyCell,
        Label,
        Button,
        Modal,
        Icon,
        Alert,
    } from '#lib/components/ui/index.js';
    import MemberSelector from '#lib/components/MemberSelector.svelte';
    import { invalidate } from '$app/navigation';
    import { get } from '#lib/translations.js';
    import { put } from '#lib/api.js';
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

    /** @param {string} csv */
    const split = (csv) => String(csv ?? '').split(',').map(s => s.trim()).filter(Boolean);

    let editModal = $state(false);
    let editGroup = $state(null);
    /** @type {string[]} */
    let editMembers = $state([]);
    /** @type {string | null} */
    let formError = $state(null);
    let saving = $state(false);

    function openEdit(g) {
        editGroup = g;
        editMembers = split(g.members);
        formError = null;
        editModal = true;
    }

    /** @param {SubmitEvent} event */
    async function save(event) {
        event.preventDefault();
        if (!editGroup) return;
        formError = null;
        saving = true;
        const response = await put('group', { pk: Number(editGroup.pk), members: editMembers.join(',') });
        saving = false;
        if (!response.ok) {
            formError = errorText(i18n, response.data?.error, 'admin.groups.error', response.status);
            return;
        }
        editModal = false;
        invalidate('app:groups');
    }
</script>

<Modal bind:open={editModal} size="md" autoclose={false} class="w-full">
    <form id="members-form" class="space-y-4" onsubmit={save}>
        <h3 class="mb-4 text-xl font-medium text-gray-900">{editGroup?.name ?? ''}</h3>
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
        <Button color="blue" type="submit" form="members-form" disabled={saving}>{i18n.t('common.save')}</Button>
        <Button color="alternative" onclick={() => editModal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    {#if data.error}
    <Alert color="red">{errorText(i18n, null, 'admin.groups.error', data.error)}</Alert>
    {/if}
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('admin.menu.members')}</h5>
        <TableSearch placeholder={i18n.t('common.search_group_name')} hoverable={true} bind:inputValue={searchTerm}>
            <TableHead>
                <TableHeadCell width="15%">{i18n.t('common.group_name')}</TableHeadCell>
                <TableHeadCell width="10%">GID</TableHeadCell>
                <TableHeadCell>{i18n.t('common.members')}</TableHeadCell>
                <TableHeadCell width="80px">{i18n.t('common.actions')}</TableHeadCell>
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
                        <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.edit')} aria-label={i18n.t('common.edit')} onclick={() => openEdit(g)}><Icon name="edit" class="w-4 h-4" /></Button>
                    </TableBodyCell>
                </TableBodyRow>
                {/each}
            </TableBody>
        </TableSearch>
    </Card>
</div>
