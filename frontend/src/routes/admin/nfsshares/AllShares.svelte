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
    import MultiSelect from '#lib/components/MultiSelect.svelte';
    import MountOptions from '#lib/components/MountOptions.svelte';
    import { MOUNT_OPTIONS_RE, presetOf } from '#lib/mountPresets.js';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post, del, qs, toObject } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { validPath } from '#lib/utils.js';

    import { onMount, onDestroy } from 'svelte';

    const i18n = get();

    let shares = $state(null);
    let servers = $state(null);
    let allGroups = $state([]);
    let homeShare = $state('');
    let homeMount = $state('/home');
    let homeOptions = $state('');
    let shareName = $state('');
    let mountPoint = $state('');
    let mountOptions = $state('');
    let exportOptions = $state('');
    /** editing an existing share (the name is its key) */
    let editing = $state(false);
    let reports = $state([]);
    /** storage server chosen in the add dialog, and its export paths */
    let shareServer = $state('');
    let exportCandidates = $state([]);
    let exportPath = $state('');
    let homeRootSaving = $state(false);
    /** @type {string | null} */
    let homeRootError = $state(null);
    let homeRootSaved = $state(false);
    let refreshInterval;
    /** @type {string | null} translated error message */
    let formError = $state(null);

    let selectedAllowedServers = $state([]);
    let selectedAllowedGroups = $state([]);

    onMount(() => {
        refreshShares();
        refreshServers();
        refreshGroups();
        refreshDariHome();
        refreshReports();
        refreshInterval = setInterval(refreshShares, 5000);
    });

    onDestroy(() => {
        if (refreshInterval) clearInterval(refreshInterval);
    });

    async function refreshShares() {
        const response = await apiGet('nfsshares');
        if (response.ok) shares = response.data;
    }

    async function refreshServers() {
        const response = await apiGet('servers');
        if (response.ok) servers = response.data;
    }

    async function refreshGroups() {
        const response = await apiGet('groups');
        if (response.ok) allGroups = response.data;
    }

    async function refreshReports() {
        const response = await apiGet('mount-reports');
        if (response.ok) reports = response.data ?? [];
    }

    async function refreshDariHome() {
        const response = await apiGet('dari-home-server');
        if (response.ok) {
            homeShare = response.data?.share_pk != null ? String(response.data.share_pk) : '';
            homeMount = response.data?.home_mount || '/home';
            homeOptions = response.data?.home_mount_options ?? '';
        }
    }

    async function saveHomeRoot(event) {
        event.preventDefault();
        homeRootError = null;
        homeRootSaved = false;
        const mount = homeMount.trim();
        if (!validPath(mount)) {
            homeRootError = i18n.t('admin.nfs.error_path');
            return;
        }
        if (!MOUNT_OPTIONS_RE.test(homeOptions.trim())) {
            homeRootError = i18n.t('common.error.invalid_mount_options');
            return;
        }
        homeRootSaving = true;
        const response = await post('dari-home-server', { share_pk: homeShare === '' ? null : Number(homeShare), home_mount: mount, home_mount_options: homeOptions.trim() });
        homeRootSaving = false;
        if (!response.ok) {
            homeRootError = errorText(i18n, response.data?.error, 'admin.nfs.error', response.status);
        } else {
            homeRootSaved = true;
        }
        refreshDariHome();
    }

    async function deleteShare(pk) {
        await del(`nfsshare${qs({ pk })}`);
        refreshShares();
    }

    async function loadExports() {
        exportCandidates = [];
        if (!shareServer) return;
        const response = await apiGet(`storage-exports${qs({ pk: shareServer })}`);
        if (response.ok) exportCandidates = response.data?.paths ?? [];
    }

    let shareModal = $state(false);

    function openShareModal() {
        exportOptions = '';
        formError = null;
        selectedAllowedServers = [];
        selectedAllowedGroups = [];
        shareServer = '';
        exportPath = '';
        exportCandidates = [];
        shareName = '';
        mountPoint = '';
        mountOptions = '';
        editing = false;
        shareModal = true;
    }

    /** @param {string} ip */
    function storageByIp(ip) {
        return storageServers.find(s => s.ip === ip || s.nfs_ip === ip);
    }

    function openEdit(share) {
        openShareModal();
        editing = true;
        shareName = share.name;
        const srv = storageByIp(share.server_ip);
        shareServer = srv ? String(srv.pk) : '';
        loadExports();
        exportPath = share.export_path;
        mountPoint = share.mount_point;
        mountOptions = share.mount_options ?? '';
        exportOptions = share.export_options ?? '';
        selectedAllowedGroups = [...(share.allowed_groups ?? [])];
        selectedAllowedServers = [...(share.allowed_servers ?? [])];
    }

    /** a mount a server has itself (fstab / its own autofs maps) as a new DARI share */
    function importMount(r) {
        openShareModal();
        if (r.storage_pk != null) shareServer = String(r.storage_pk);
        loadExports();
        exportPath = r.export_path ?? '';
        mountPoint = r.mount_point ?? '';
        mountOptions = (r.options ?? '').split(',').filter(o => o && o !== 'defaults' && o !== '_netdev' && !o.startsWith('x-systemd') && o !== 'auto' && o !== 'noauto' && o !== 'nofail' && o !== 'user').join(',');
        shareName = (r.mount_point ?? '').split('/').filter(Boolean).join('-').replace(/[^A-Za-z0-9._-]/g, '').slice(0, 64);
        selectedAllowedServers = r.server ? [r.server] : [];
    }

    async function handleSubmit(event) {
        event.preventDefault();
        formError = null;
        const f = toObject(new FormData(event.currentTarget));
        const name = shareName.trim();
        const export_path = exportPath.trim();
        const srv = storageServers.find(s => String(s.pk) === String(shareServer));
        const mount_point = mountPoint.trim();
        if (!MOUNT_OPTIONS_RE.test(mountOptions.trim())) {
            formError = i18n.t('common.error.invalid_mount_options');
            return;
        }
        if (!/^[A-Za-z0-9=,_-]*$/.test(exportOptions.trim())) {
            formError = i18n.t('common.error.invalid_export_options');
            return;
        }

        if (!name || !srv) {
            formError = i18n.t('admin.nfs.error_required');
            return;
        }
        if (!validPath(export_path) || !validPath(mount_point)) {
            formError = i18n.t('admin.nfs.error_path');
            return;
        }

        const response = await post('nfsshare', {
            name,
            server_ip: srv.ip,
            export_path,
            mount_point,
            mount_options: mountOptions.trim(),
            export_options: exportOptions.trim(),
            allowed_groups: selectedAllowedGroups.join(', '),
            allowed_servers: selectedAllowedServers.join(', '),
        });
        if (!response.ok) {
            formError = errorText(i18n, response.data?.error, 'admin.nfs.error', response.status);
            return;
        }
        shareModal = false;
        refreshShares();
    }

    let computeServers = $derived(servers ? servers.filter(s => s.server_type === 'compute' || s.server_type === 'desktop') : []);
    let storageServers = $derived(servers ? servers.filter(s => s.storage || s.server_type === 'storage') : []);
    let computeServerItems = $derived(computeServers.map(s => ({ name: `${s.domainname} (${s.ip})`, value: s.domainname })));
</script>

<Modal bind:open={shareModal} size="md" autoclose={false} class="w-full">
    <form id="share-form" class="space-y-4" onsubmit={handleSubmit}>
        <h3 class="mb-4 text-xl font-medium text-gray-900 dark:text-white">{editing ? i18n.t('admin.nfs.edit_title') : i18n.t('admin.nfs.add_title')}</h3>
        <div class="flex gap-3 mb-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.nfs.storage_server')}</span>
                <Select bind:value={shareServer} onchange={loadExports}>
                    <option value="" disabled>{i18n.t('admin.nfs.select_server')}</option>
                    {#each storageServers as srv}
                    <option value={String(srv.pk)}>{srv.domainname} ({srv.ip})</option>
                    {/each}
                </Select>
            </Label>
            <Label class="w-full space-y-2">
                <span>{i18n.t('user.name')}</span>
                <Input type="text" name="name" bind:value={shareName} placeholder="shared-data" readonly={editing} />
            </Label>
        </div>
        <div class="flex gap-3 mb-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.nfs.export_path')}</span>
                <Input type="text" list="export-candidates" bind:value={exportPath} placeholder="/export/data" disabled={!shareServer} autocomplete="off" />
                <datalist id="export-candidates">
                    {#each exportCandidates as path}
                    <option value={path}></option>
                    {/each}
                </datalist>
            </Label>
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.nfs.mount_point')}</span>
                <Input type="text" name="mount_point" bind:value={mountPoint} placeholder="/mnt/data" />
            </Label>
        </div>
        <div class="mb-3">
            <MountOptions bind:value={mountOptions} id="share-mount-options" />
        </div>
        <details class="mb-3" open={!!exportOptions}>
            <summary class="cursor-pointer text-sm">{i18n.t('admin.nfs.export_options')}</summary>
            <Input type="text" class="mt-2 font-mono text-sm" bind:value={exportOptions} placeholder="rw,async,no_subtree_check,insecure,root_squash" autocomplete="off" />
        </details>
        <div class="mb-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.allowed_groups_hint')}</span>
                <GroupSelector groups={allGroups} bind:selected={selectedAllowedGroups} />
            </Label>
        </div>
        <div class="mb-5">
            <Label class="space-y-2">
                <span>{i18n.t('admin.nfs.allowed_servers_hint')}</span>
            </Label>
            <div class="mt-2">
                <MultiSelect
                    items={computeServerItems}
                    bind:selected={selectedAllowedServers}
                    labelKey="name"
                    valueKey="value"
                    placeholder={i18n.t('admin.nfs.search_server')}
                    emptyText={i18n.t('admin.servers.no_compute')}
                />
            </div>
            {#if formError}
            {#key formError}
            <Alert color="red" class="mt-3" dismissable>{formError}</Alert>
            {/key}
            {/if}
        </div>
    </form>
    {#snippet footer()}
        <Button color="blue" type="submit" form="share-form">{editing ? i18n.t('common.save') : i18n.t('common.add')}</Button>
        <Button color="alternative" onclick={() => shareModal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <div class="flex justify-between items-center mb-5">
            <h5 class="text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t('admin.nfs.home_title')}</h5>
        </div>
        <form class="flex flex-wrap items-end gap-3" onsubmit={saveHomeRoot}>
            <Label class="space-y-2 w-full max-w-md">
                <span>{i18n.t('admin.nfs.home_share')}</span>
                <Select bind:value={homeShare} onchange={() => {
                    const sh = (shares ?? []).find(x => String(x.pk) === homeShare);
                    if (sh?.mount_point) homeMount = sh.mount_point;
                }}>
                    <option value="">{i18n.t('admin.nfs.none')}</option>
                    {#each shares ?? [] as sh}
                    <option value={String(sh.pk)}>{sh.name} ({sh.server_ip}:{sh.export_path})</option>
                    {/each}
                </Select>
            </Label>
            <Label class="space-y-2 w-full max-w-xs">
                <span>{i18n.t('admin.nfs.home_mount')}</span>
                <Input type="text" name="home_mount" bind:value={homeMount} placeholder="/home" />
            </Label>
            <div class="w-full max-w-md">
                <MountOptions bind:value={homeOptions} id="home-mount-options" />
            </div>
            <Button type="submit" color="blue" disabled={homeRootSaving}>{i18n.t('common.save')}</Button>
        </form>
        {#if homeRootError}
        {#key homeRootError}
        <Alert color="red" class="mt-3" dismissable>{homeRootError}</Alert>
        {/key}
        {/if}
        {#if homeRootSaved}
        <Alert color="green" class="mt-3" dismissable onclose={() => homeRootSaved = false}>{i18n.t('admin.settings.saved')}</Alert>
        {/if}
    </Card>
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <div class="flex justify-between">
            <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t('admin.nfs.title')}</h5>
            <Button class="h-10 w-10" size="xs" color="blue" onclick={openShareModal}><Icon name="plus" /></Button>
        </div>
        <Table class="text-center">
            <TableHead>
                <TableHeadCell>{i18n.t('user.name')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.server_ip')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.export_path')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.mount_point')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.mount_preset')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.allowed_groups')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.allowed_servers')}</TableHeadCell>
                <TableHeadCell width="100px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !shares}
                <TableBodyRow>
                    <TableBodyCell colspan="8" class="text-center">{i18n.t('admin.nfs.loading')}</TableBodyCell>
                </TableBodyRow>
                {:else if shares.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="8" class="text-center">{i18n.t('admin.nfs.no_shares')}</TableBodyCell>
                </TableBodyRow>
                {:else}
                {#each shares as share}
                <TableBodyRow>
                    <TableBodyCell>{share.name}</TableBodyCell>
                    <TableBodyCell>{share.server_ip}</TableBodyCell>
                    <TableBodyCell><code>{share.export_path}</code></TableBodyCell>
                    <TableBodyCell><code>{share.mount_point}</code></TableBodyCell>
                    <TableBodyCell title={share.mount_options}>{i18n.t(`admin.nfs.preset_${presetOf(share.mount_options)}`)}</TableBodyCell>
                    <TableBodyCell>{share.allowed_groups && share.allowed_groups.length > 0 ? share.allowed_groups.join(', ') : i18n.t('common.all')}</TableBodyCell>
                    <TableBodyCell>{share.allowed_servers && share.allowed_servers.length > 0 ? share.allowed_servers.join(', ') : i18n.t('common.all')}</TableBodyCell>
                    <TableBodyCell>
                        <Button size="sm" color="alternative" class="border-0" onclick={() => openEdit(share)}><Icon name="edit" class="w-4 h-4" /></Button>
                        <Button size="sm" color="alternative" class="border-0" onclick={() => deleteShare(share.pk)}><Icon name="trash-bin" class="w-4 h-4" /></Button>
                    </TableBodyCell>
                </TableBodyRow>
                {/each}
                {/if}
            </TableBody>
        </Table>
    </Card>
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t('admin.nfs.reports_title')}</h5>
        <Table class="text-center">
            <TableHead>
                <TableHeadCell>{i18n.t('admin.nfs.server')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.kind')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.source')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.mount_point')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.mount_options')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.nfs.title')}</TableHeadCell>
                <TableHeadCell width="100px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#each reports as r}
                <TableBodyRow>
                    <TableBodyCell>{r.server}</TableBodyCell>
                    <TableBodyCell>{r.kind === 'fstab' ? 'fstab' : 'autofs'}</TableBodyCell>
                    <TableBodyCell><code>{r.source}</code>{#if r.storage} <span class="text-xs">({r.storage})</span>{/if}</TableBodyCell>
                    <TableBodyCell><code>{r.mount_point}</code></TableBodyCell>
                    <TableBodyCell class="max-w-xs truncate" title={r.options}><code class="text-xs">{r.options}</code></TableBodyCell>
                    <TableBodyCell>{r.share ?? '-'}</TableBodyCell>
                    <TableBodyCell>
                        {#if !r.share}
                        <Button size="xs" color="blue" onclick={() => importMount(r)}>{i18n.t('admin.nfs.import')}</Button>
                        {/if}
                    </TableBodyCell>
                </TableBodyRow>
                {:else}
                <TableBodyRow>
                    <TableBodyCell colspan="7" class="text-center">{i18n.t('admin.nfs.no_reports')}</TableBodyCell>
                </TableBodyRow>
                {/each}
            </TableBody>
        </Table>
    </Card>
</div>
