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
    import { get as apiGet, post, del, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { validIp } from '#lib/utils.js';
    import { onMount } from 'svelte';

    /** @type {{ groups: any[], admin?: boolean, filter?: (h: any) => boolean }} */
    let { groups = [], admin = false, filter = () => true } = $props();

    const i18n = get();

    let hosts = $state(null);
    let shown = $derived((hosts ?? []).filter(filter));
    let modal = $state(false);
    let editPk = $state(null);
    let editName = $state('');
    let editIp = $state('');
    let editOwner = $state('');
    let editGroups = $state([]);
    let formError = $state('');
    let pageError = $state('');

    async function load() {
        const r = await apiGet('vpn-hosts');
        if (r.ok && Array.isArray(r.data)) hosts = r.data;
    }
    onMount(load);

    function openAdd() {
        editPk = null;
        editName = '';
        editIp = '';
        editOwner = !admin && groups.length === 1 ? String(groups[0].pk) : '';
        editGroups = [];
        formError = '';
        modal = true;
    }
    function openEdit(h) {
        editPk = h.pk;
        editName = h.name;
        editIp = h.ip;
        editOwner = h.lab_group_pk == null ? '' : String(h.lab_group_pk);
        editGroups = [...(h.allowed_groups ?? [])];
        formError = '';
        modal = true;
    }
    async function save(e) {
        e.preventDefault();
        formError = '';
        if (!editName.trim() || !validIp(editIp.trim())) {
            formError = i18n.t('admin.vpn_hosts.error_fields');
            return;
        }
        if (!admin && editOwner === '') {
            formError = i18n.t('admin.vpn_hosts.error_owner');
            return;
        }
        const body = { name: editName.trim(), ip: editIp.trim(), allowed_groups: editGroups.join(', ') };
        if (editPk != null) body.pk = editPk;
        if (editOwner !== '') body.lab_group_pk = Number(editOwner);
        const r = await post('vpn-host', body);
        if (!r.ok) {
            formError = errorText(i18n, r.data?.error, 'admin.servers.error', r.status);
            return;
        }
        modal = false;
        await load();
    }
    async function remove(h) {
        if (!confirm(i18n.t('admin.vpn_hosts.delete_confirm', { name: h.name }))) return;
        const r = await del('vpn-host' + qs({ pk: h.pk }));
        pageError = r.ok ? '' : errorText(i18n, r.data?.error, 'admin.servers.error', r.status);
        await load();
    }
</script>

<Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
    <div class="flex justify-between">
        <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t('admin.vpn_hosts.title')}</h5>
        <Button class="h-10 w-10" size="xs" color="blue" onclick={openAdd}><Icon name="plus" /></Button>
    </div>
    {#if pageError}<Alert color="red" class="mb-3" dismissable>{pageError}</Alert>{/if}
    <Table hoverable={true}>
        <TableHead>
            <TableHeadCell>{i18n.t('admin.vpn_hosts.name')}</TableHeadCell>
            <TableHeadCell>{i18n.t('admin.vpn_hosts.kind')}</TableHeadCell>
            <TableHeadCell>IP</TableHeadCell>
            <TableHeadCell>{i18n.t('admin.vpn_hosts.owner')}</TableHeadCell>
            <TableHeadCell>{i18n.t('admin.vpn_hosts.access_groups')}</TableHeadCell>
            <TableHeadCell class="w-1"></TableHeadCell>
        </TableHead>
        <TableBody>
            {#each shown as h (h.kind + h.pk)}
            <TableBodyRow>
                <TableBodyCell>{h.name}</TableBodyCell>
                <TableBodyCell>{i18n.t(`admin.vpn_hosts.kind_${h.kind}`)}</TableBodyCell>
                <TableBodyCell>{h.ip}</TableBodyCell>
                <TableBodyCell>{h.lab_group ?? i18n.t('admin.vpn_hosts.shared')}</TableBodyCell>
                <TableBodyCell>{(h.allowed_groups ?? []).join(', ') || '-'}</TableBodyCell>
                <TableBodyCell>
                    {#if h.kind === 'manual'}
                    <div class="flex gap-1 justify-center">
                        <Button size="sm" color="alternative" class="border-0" onclick={() => openEdit(h)}><Icon name="edit" class="w-4 h-4" /></Button>
                        <Button size="sm" color="alternative" class="border-0" onclick={() => remove(h)}><Icon name="trash-bin" class="w-4 h-4" /></Button>
                    </div>
                    {/if}
                </TableBodyCell>
            </TableBodyRow>
            {/each}
        </TableBody>
    </Table>
</Card>

<Modal title={i18n.t('admin.vpn_hosts.title')} bind:open={modal} size="md" autoclose={false}>
    <form class="space-y-3" id="vpn-host-form" onsubmit={save}>
        <Label class="space-y-2">
            <span>{i18n.t('admin.vpn_hosts.name')}</span>
            <Input type="text" bind:value={editName} autocomplete="off" />
        </Label>
        <Label class="space-y-2">
            <span>IP</span>
            <Input type="text" bind:value={editIp} autocomplete="off" />
        </Label>
        <Label class="space-y-2">
            <span>{i18n.t('admin.vpn_hosts.owner')}</span>
            <Select bind:value={editOwner}>
                {#if admin}<option value="">{i18n.t('admin.vpn_hosts.shared')}</option>{/if}
                {#each groups as g (g.pk)}
                <option value={String(g.pk)}>{g.name}</option>
                {/each}
            </Select>
        </Label>
        <Label class="space-y-2">
            <span>{i18n.t('admin.vpn_hosts.access_groups')}</span>
            <GroupSelector groups={groups.filter(g => String(g.pk) !== editOwner)} bind:selected={editGroups} />
        </Label>
        {#if formError}<Alert color="red">{formError}</Alert>{/if}
    </form>
    {#snippet footer()}
        <Button color="blue" type="submit" form="vpn-host-form">{i18n.t('common.save')}</Button>
        <Button color="alternative" onclick={() => modal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>
