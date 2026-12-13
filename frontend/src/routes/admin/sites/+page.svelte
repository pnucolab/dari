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
        Icon,
    } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post, del, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { validCidr } from '#lib/utils.js';

    import { onMount } from 'svelte';

    const i18n = get();

    let sites = $state(null);

    let siteModal = $state(false);
    let editPk = $state(null);
    let editName = $state('');
    let editSubnet = $state('');
    /** @type {string | null} translated error message */
    let formError = $state(null);

    let deleteModal = $state(false);
    let deleteTarget = $state(null);
    /** @type {string | null} */
    let listError = $state(null);

    onMount(refreshSites);

    async function refreshSites() {
        const response = await apiGet('sites');
        if (response.ok) sites = response.data;
        else sites = sites ?? [];
    }

    function openModal(site = null) {
        editPk = site?.pk ?? null;
        editName = site?.name ?? '';
        editSubnet = site?.nfs_subnet ?? '';
        formError = null;
        siteModal = true;
    }

    async function handleSubmit(event) {
        event.preventDefault();
        formError = null;
        const name = editName.trim();
        const nfs_subnet = editSubnet.trim();
        if (!name) {
            formError = i18n.t('admin.sites.error_name');
            return;
        }
        if (!validCidr(nfs_subnet)) {
            formError = i18n.t('common.error.invalid_subnet');
            return;
        }
        const body = { name, nfs_subnet };
        if (editPk !== null) body.pk = Number(editPk);
        const response = await post('site', body);
        if (!response.ok) {
            formError = errorText(i18n, response.data?.error, 'admin.sites.error', response.status);
            return;
        }
        siteModal = false;
        refreshSites();
    }

    function askDelete(site) {
        deleteTarget = site;
        deleteModal = true;
    }

    async function deleteSite() {
        const site = deleteTarget;
        deleteModal = false;
        deleteTarget = null;
        if (!site) return;
        listError = null;
        const response = await del(`site${qs({ pk: site.pk })}`);
        if (!response.ok) listError = errorText(i18n, response.data?.error, 'admin.sites.error', response.status);
        refreshSites();
    }
</script>

<Modal bind:open={siteModal} size="sm" autoclose={false} class="w-full">
    <form id="site-form" class="space-y-4" onsubmit={handleSubmit}>
        <h3 class="mb-4 text-xl font-medium text-gray-900 dark:text-white">{i18n.t(editPk !== null ? 'admin.sites.edit_title' : 'admin.sites.add_title')}</h3>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.sites.name')}</span>
            <Input type="text" name="name" bind:value={editName} placeholder={i18n.t('admin.sites.name_placeholder')} />
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.sites.nfs_subnet')}</span>
            <Input type="text" name="nfs_subnet" bind:value={editSubnet} placeholder="192.168.10.0/24" />
        </Label>
        <p class="text-sm text-gray-500">{i18n.t('admin.sites.subnet_hint')}</p>
        {#if formError}
        {#key formError}
        <Alert color="red" dismissable>{formError}</Alert>
        {/key}
        {/if}
    </form>
    {#snippet footer()}
        <Button color="blue" type="submit" form="site-form">{editPk !== null ? i18n.t('common.save') : i18n.t('common.add')}</Button>
        <Button color="alternative" onclick={() => siteModal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={deleteModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12 dark:text-gray-200" />
        <h3 class="mb-5 text-lg font-normal text-gray-500 dark:text-gray-400">{i18n.t('admin.sites.delete_confirm', { name: deleteTarget?.name ?? '' })}</h3>
        <Button color="red" onclick={deleteSite}>{i18n.t('common.yes')}</Button>
        <Button color="alternative">{i18n.t('common.no')}</Button>
    </div>
</Modal>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <div class="flex justify-between">
            <h5 class="mb-2 text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t('admin.sites.title')}</h5>
            <Button class="h-10 w-10" size="xs" color="blue" aria-label={i18n.t('admin.sites.add_title')} onclick={() => openModal()}><Icon name="plus" /></Button>
        </div>
        <p class="mb-5 text-sm text-gray-500">{i18n.t('admin.sites.description')}</p>
        {#if listError}
        {#key listError}
        <Alert color="red" class="mb-4" dismissable>{listError}</Alert>
        {/key}
        {/if}
        <Table class="text-center">
            <TableHead>
                <TableHeadCell>{i18n.t('admin.sites.name')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.sites.nfs_subnet')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.sites.server_count')}</TableHeadCell>
                <TableHeadCell width="100px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !sites}
                <TableBodyRow>
                    <TableBodyCell colspan="4" class="text-center">{i18n.t('admin.sites.loading')}</TableBodyCell>
                </TableBodyRow>
                {:else if sites.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="4" class="text-center">{i18n.t('admin.sites.none')}</TableBodyCell>
                </TableBodyRow>
                {:else}
                {#each sites as site (site.pk)}
                <TableBodyRow>
                    <TableBodyCell>{site.name}</TableBodyCell>
                    <TableBodyCell><code>{site.nfs_subnet}</code></TableBodyCell>
                    <TableBodyCell>{site.server_count ?? 0}</TableBodyCell>
                    <TableBodyCell>
                        <div class="flex gap-1 justify-center">
                            <Button size="sm" color="alternative" class="border-0" aria-label={i18n.t('common.edit')} onclick={() => openModal(site)}><Icon name="edit" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0" aria-label={i18n.t('common.delete')} onclick={() => askDelete(site)}><Icon name="trash-bin" class="w-4 h-4" /></Button>
                        </div>
                    </TableBodyCell>
                </TableBodyRow>
                {/each}
                {/if}
            </TableBody>
        </Table>
    </Card>
</div>
