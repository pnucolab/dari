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
        Button,
        Alert,
        Icon,
    } from '#lib/components/ui/index.js';
    import GroupSelector from '#lib/components/GroupSelector.svelte';
    import MultiSelect from '#lib/components/MultiSelect.svelte';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { onMount } from 'svelte';

    const i18n = get();

    /** @type {any[] | null} */
    let shares = $state(null);
    /** @type {any[]} */
    let myGroups = $state([]);
    /** @type {any[]} */
    let myServers = $state([]);
    /** @type {string | null} */
    let pageError = $state(null);

    onMount(async () => {
        refresh();
        const [g, s] = await Promise.all([apiGet('groups'), apiGet('lab/servers')]);
        if (g.ok && Array.isArray(g.data)) myGroups = g.data;
        if (s.ok && Array.isArray(s.data)) myServers = s.data;
    });

    async function refresh() {
        const r = await apiGet('nfsshares');
        if (r.ok && Array.isArray(r.data)) shares = r.data;
        else {
            shares = shares ?? [];
            pageError = errorText(i18n, r.data?.error, 'admin.nfs.error', r.status);
        }
    }

    let serverItems = $derived(myServers.map(s => ({ name: s.domainname, value: s.domainname })));

    let editModal = $state(false);
    let editShare = $state(null);
    /** @type {string[]} */
    let editGroups = $state([]);
    /** @type {string[]} */
    let editServers = $state([]);
    /** @type {string | null} */
    let formError = $state(null);
    let saving = $state(false);

    function openEdit(share) {
        editShare = share;
        editGroups = (share.allowed_groups ?? []).filter(n => myGroups.some(g => g.name === n));
        // only own servers are edited here (the others stay)
        editServers = (share.allowed_servers ?? []).filter(n => myServers.some(s => s.domainname === n));
        formError = null;
        editModal = true;
    }

    /** @param {SubmitEvent} event */
    async function save(event) {
        event.preventDefault();
        if (!editShare) return;
        formError = null;
        saving = true;
        const r = await post('nfsshare', {
            name: editShare.name,
            allowed_groups: editGroups.join(','),
            allowed_servers: editServers.join(','),
        });
        saving = false;
        if (!r.ok) {
            formError = errorText(i18n, r.data?.error, 'admin.nfs.error', r.status);
            return;
        }
        editModal = false;
        refresh();
    }
</script>

<Modal bind:open={editModal} size="md" autoclose={false} class="w-full">
    <form id="group-share-form" class="space-y-4" onsubmit={save}>
        <h3 class="mb-2 text-xl font-medium text-gray-900">{editShare?.name ?? ''}</h3>
        <p class="text-sm"><code>{editShare?.server_ip}:{editShare?.export_path}</code> → <code>{editShare?.mount_point}</code></p>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.allowed_groups')}</span>
            <GroupSelector groups={myGroups} bind:selected={editGroups} />
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.nfs.allowed_servers')}</span>
            <MultiSelect items={serverItems} bind:selected={editServers} labelKey="name" valueKey="value" placeholder={i18n.t('admin.nfs.select_server')} emptyText={i18n.t('admin.servers.no_compute')} />
        </Label>
        {#if formError}
        {#key formError}
        <Alert color="red" dismissable>{formError}</Alert>
        {/key}
        {/if}
    </form>
    {#snippet footer()}
        <Button color="blue" type="submit" form="group-share-form" disabled={saving}>{i18n.t('common.save')}</Button>
        <Button color="alternative" onclick={() => editModal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    {#if pageError}
    <Alert color="red" dismissable>{pageError}</Alert>
    {/if}
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('admin.nfs.title')}</h5>
        <Table class="text-center">
            <TableHead>
                <TableHeadCell>{i18n.t('user.name')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.server_ip')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.export_path')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.mount_point')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.allowed_groups')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.allowed_servers')}</TableHeadCell>
                <TableHeadCell width="80px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !shares}
                <TableBodyRow><TableBodyCell colspan="7" class="text-center">{i18n.t('admin.nfs.loading')}</TableBodyCell></TableBodyRow>
                {:else if shares.length === 0}
                <TableBodyRow><TableBodyCell colspan="7" class="text-center">{i18n.t('admin.nfs.no_shares')}</TableBodyCell></TableBodyRow>
                {:else}
                {#each shares as share (share.pk)}
                <TableBodyRow>
                    <TableBodyCell>{share.name}</TableBodyCell>
                    <TableBodyCell>{share.server_ip}</TableBodyCell>
                    <TableBodyCell><code>{share.export_path}</code></TableBodyCell>
                    <TableBodyCell><code>{share.mount_point}</code></TableBodyCell>
                    <TableBodyCell class="whitespace-normal">{(share.allowed_groups ?? []).join(', ')}</TableBodyCell>
                    <TableBodyCell class="whitespace-normal">{(share.allowed_servers ?? []).length ? share.allowed_servers.join(', ') : i18n.t('common.all')}</TableBodyCell>
                    <TableBodyCell>
                        {#if share.editable}
                        <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.edit')} aria-label={i18n.t('common.edit')} onclick={() => openEdit(share)}><Icon name="edit" class="w-4 h-4" /></Button>
                        {/if}
                    </TableBodyCell>
                </TableBodyRow>
                {/each}
                {/if}
            </TableBody>
        </Table>
    </Card>
</div>
