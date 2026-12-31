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
        Button,
        Alert,
        Select,
        Icon,
    } from '#lib/components/ui/index.js';
    import GroupSelector from '#lib/components/GroupSelector.svelte';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post, del } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { formatDate } from '#lib/utils.js';

    import { onMount } from 'svelte';

    const i18n = get();

    let ranges = $state(null);
    let allGroups = $state([]);
    /** @type {string | null} */
    let listError = $state(null);

    let modal = $state(false);
    /** @type {number | null} */
    let editPk = $state(null);
    let editRange = $state('');
    let editType = $state('compute');
    /** @type {string[]} */
    let editGroups = $state([]);
    let editLab = $state('');
    /** @type {string | null} */
    let formError = $state(null);
    let saving = $state(false);

    let deleteTarget = $state(null);
    let deleteModal = $state(false);

    onMount(() => {
        refresh();
        apiGet('groups').then(r => { if (r.ok) allGroups = r.data; });
    });

    async function refresh() {
        const response = await apiGet('enroll-ranges');
        if (response.ok && Array.isArray(response.data)) {
            ranges = response.data;
            listError = null;
        } else {
            ranges = ranges ?? [];
            listError = errorText(i18n, response.data?.error, 'admin.enroll.error', response.status);
        }
    }

    function openCreate() {
        editPk = null;
        editRange = '';
        editType = 'compute';
        editGroups = [];
        editLab = '';
        formError = null;
        modal = true;
    }

    function openEdit(r) {
        editPk = r.pk;
        editRange = r.spec;
        editType = r.server_type;
        editGroups = [...(r.allowed_groups ?? [])];
        editLab = r.lab_group ?? '';
        formError = null;
        modal = true;
    }

    /** @param {SubmitEvent} event */
    async function handleSubmit(event) {
        event.preventDefault();
        formError = null;
        const lab = editGroups.includes(editLab) ? editLab : '';
        /** @type {Record<string, any>} */
        const body = { range: editRange.trim(), server_type: editType, allowed_groups: editGroups.join(', '), lab_group: lab };
        if (editPk !== null) body.pk = editPk;
        saving = true;
        const response = await post('enroll-ranges', body);
        saving = false;
        if (!response.ok) {
            formError = errorText(i18n, response.data?.error, 'admin.enroll.error', response.status);
            return;
        }
        modal = false;
        refresh();
    }

    async function confirmDelete() {
        if (!deleteTarget) return;
        const response = await del('enroll-ranges', { pk: deleteTarget.pk });
        deleteTarget = null;
        if (!response.ok) listError = errorText(i18n, response.data?.error, 'admin.enroll.error', response.status);
        refresh();
    }
</script>

<Modal bind:open={modal} size="sm" autoclose={false} class="w-full">
    <form id="range-form" class="space-y-4" onsubmit={handleSubmit}>
        <h3 class="mb-4 text-xl font-medium text-gray-900">{i18n.t(editPk === null ? 'admin.enroll.add' : 'admin.enroll.edit')}</h3>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.enroll.range')}</span>
            <Input type="text" name="range" bind:value={editRange} required placeholder="10.0.0.0/24, 10.0.0.10-10.0.0.20" autocomplete="off" />
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.enroll.type')}</span>
            <Select name="server_type" bind:value={editType}>
                <option value="compute">{i18n.t('admin.enroll.type_compute')}</option>
                <option value="desktop">{i18n.t('admin.enroll.type_desktop')}</option>
            </Select>
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.allowed_groups_hint')}</span>
            <GroupSelector groups={allGroups} bind:selected={editGroups} />
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.servers.owner_lab')}</span>
            <Select name="lab_group" bind:value={editLab}>
                <option value="">{i18n.t('admin.servers.no_owner_lab')}</option>
                {#each editGroups as g (g)}
                <option value={g}>{g}</option>
                {/each}
            </Select>
        </Label>
        {#if formError}
        {#key formError}
        <Alert color="red" dismissable>{formError}</Alert>
        {/key}
        {/if}
    </form>
    {#snippet footer()}
        <Button color="blue" type="submit" form="range-form" disabled={saving}>{editPk === null ? i18n.t('common.add') : i18n.t('common.save')}</Button>
        <Button color="alternative" onclick={() => modal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={deleteModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12" />
        <h3 class="mb-5 text-lg font-normal text-gray-500">{i18n.t('admin.enroll.delete_confirm', { range: deleteTarget?.spec ?? '' })}</h3>
        <Button color="red" onclick={confirmDelete}>{i18n.t('common.yes')}</Button>
        <Button color="alternative" onclick={() => (deleteTarget = null)}>{i18n.t('common.no')}</Button>
    </div>
</Modal>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <div class="mb-4 flex items-center justify-between">
            <h3 class="text-xl font-semibold text-gray-900">{i18n.t('admin.enroll.title')}</h3>
            <Button color="blue" size="sm" onclick={openCreate}>{i18n.t('admin.enroll.add')}</Button>
        </div>
        {#if listError}
        <Alert color="red" class="mb-4">{listError}</Alert>
        {/if}
        <Table hoverable={true} class="text-center">
            <TableHead>
                <TableHeadCell>{i18n.t('admin.enroll.range')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.enroll.type')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.enroll.groups')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.owner_lab')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.enroll.enrolled')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.enroll.created')}</TableHeadCell>
                <TableHeadCell width="100px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if ranges && ranges.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="7" class="text-center">{i18n.t('common.no_items')}</TableBodyCell>
                </TableBodyRow>
                {/if}
                {#each ranges ?? [] as r (r.pk)}
                <TableBodyRow>
                    <TableBodyCell class="font-mono">{r.spec}</TableBodyCell>
                    <TableBodyCell>{i18n.t(r.server_type === 'desktop' ? 'admin.enroll.type_desktop' : 'admin.enroll.type_compute')}</TableBodyCell>
                    <TableBodyCell>{(r.allowed_groups ?? []).join(', ') || '-'}</TableBodyCell>
                    <TableBodyCell>{r.lab_group ?? '-'}</TableBodyCell>
                    <TableBodyCell>{r.enrolled}</TableBodyCell>
                    <TableBodyCell class="text-xs">{formatDate(r.created_at)}</TableBodyCell>
                    <TableBodyCell>
                        <div class="flex gap-1 justify-center">
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.edit')} aria-label={i18n.t('common.edit')} onclick={() => openEdit(r)}><Icon name="edit" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.delete')} aria-label={i18n.t('common.delete')} onclick={() => { deleteTarget = r; deleteModal = true; }}><Icon name="trash-bin" class="w-4 h-4" /></Button>
                        </div>
                    </TableBodyCell>
                </TableBodyRow>
                {/each}
            </TableBody>
        </Table>
    </Card>
</div>
