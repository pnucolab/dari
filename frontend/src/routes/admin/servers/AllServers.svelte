<script>
    import StatsCells from '#lib/components/StatsCells.svelte';
    import VpnHosts from '#lib/components/VpnHosts.svelte';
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
    import { validIp, ipInCidr, validScratchDir } from '#lib/utils.js';

    import { onMount, onDestroy } from 'svelte';

    const i18n = get();

    let servers = $state(null);
    let stats = $state({});
    let allGroups = $state([]);
    let sites = $state([]);
    let refreshInterval;

    let addServerType = $state('compute');
    // compute and desktop servers are set up the same way
    const isClient = (t) => t === 'compute' || t === 'desktop';
    let serverModal = $state(false);
    let serverModifying = $state(false);

    let editPk = $state('');
    let editDomainname = $state('');
    let editIp = $state('');
    let editPort = $state('');
    let editAllowedGroups = $state([]);
    /** @type {number | ''} */
    let editSitePk = $state('');
    let editNfsIp = $state('');
    /** @type {number | ''} owner lab (compute only) */
    let editLabPk = $state('');
    /** the edited server's owner lab as loaded (kept selectable while the groups load) */
    let originalLab = $state(null);
    let editScratchDir = $state('/scratch');
    /** @type {number | string | null} */
    let editPurgeDays = $state(0);
    let editHomeRemovalDays = $state(0);
    let editIgpu = $state(false);
    let editStorage = $state(false);
    /** @type {string | null} translated error message */
    let formError = $state(null);

    // API keys are shown only once: right after creating a server or rotating its key
    let apiKeyModal = $state(false);
    let apiKeyValue = $state('');
    let apiKeyCopied = $state(false);
    let rotateModal = $state(false);
    let rotateTarget = $state(null);

    function showApiKey(key) {
        apiKeyValue = key || '';
        apiKeyCopied = false;
        apiKeyModal = true;
    }

    async function copyApiKey() {
        try {
            await navigator.clipboard.writeText(apiKeyValue);
            apiKeyCopied = true;
        } catch {
            // clipboard not available (e.g. an insecure context): the key is selectable in the box
        }
    }

    function closeApiKey() {
        apiKeyModal = false;
        apiKeyValue = '';
    }

    function askRotate(server) {
        rotateTarget = server;
        rotateModal = true;
    }

    async function rotateKey() {
        const server = rotateTarget;
        rotateModal = false;
        rotateTarget = null;
        if (!server) return;
        const response = await post('server/rotate-key', { pk: Number(server.pk) });
        if (response.ok && response.data?.api_key) {
            showApiKey(response.data.api_key);
            refreshServers();
        }
    }

    onMount(() => {
        refreshServers();
        refreshGroups();
        refreshSites();
        refreshStats();
        loadAlerts();
        refreshInterval = setInterval(refreshStats, 5000);
    });

    onDestroy(() => {
        if (refreshInterval) clearInterval(refreshInterval);
    });

    async function refreshServers() {
        const response = await apiGet('servers');
        if (response.ok) servers = response.data;
    }

    async function refreshStats() {
        const response = await apiGet('servers/stats');
        if (response.ok) stats = response.data;
    }

    /** @type {{ color: 'green' | 'red', text: string } | null} */
    let notice = $state(null);

    let accessModal = $state(false);
    /** @type {any} */
    let accessTarget = $state(null);
    /** @type {string[]} */
    let accessGroups = $state([]);
    let accessError = $state('');
    /** @param {any} server */
    function openAccess(server) {
        accessTarget = server;
        accessGroups = [...(server.allowed_groups ?? [])];
        accessError = '';
        accessModal = true;
    }
    async function saveAccess() {
        const r = await post('server/access', { pk: accessTarget.pk, allowed_groups: accessGroups.join(',') });
        if (!r.ok) { accessError = errorText(i18n, r.data?.error, 'admin.servers.error', r.status); return; }
        accessModal = false;
        await refreshServers();
    }
    /** @param {any} server */
    async function wakeServer(server) {
        const r = await post('server/wake', { pk: server.pk });
        notice = r.ok
            ? { color: 'green', text: i18n.t('admin.servers.wake_sent', { name: server.domainname, relay: r.data.relay }) }
            : { color: 'red', text: errorText(i18n, r.data?.error, 'admin.servers.error', r.status) };
    }

    let alertOffline = $state(10);
    let alertGpuTemp = $state(85);
    let alertMsg = $state('');
    async function loadAlerts() {
        const r = await apiGet('alert-settings');
        if (r.ok) { alertOffline = r.data.offline_minutes; alertGpuTemp = r.data.gpu_temp; }
    }
    /** @param {SubmitEvent} e */
    async function saveAlerts(e) {
        e.preventDefault();
        const r = await post('alert-settings', { offline_minutes: Number(alertOffline), gpu_temp: Number(alertGpuTemp) });
        alertMsg = r.ok ? i18n.t('admin.settings.saved') : errorText(i18n, r.data?.error, 'admin.servers.error', r.status);
    }

    async function refreshGroups() {
        const response = await apiGet('groups');
        if (response.ok) allGroups = response.data;
    }

    async function refreshSites() {
        const response = await apiGet('sites');
        if (response.ok) sites = response.data;
    }

    async function deleteServer(pk) {
        await del(`server${qs({ pk })}`);
        refreshServers();
    }

    function openAddModal(type) {
        addServerType = type;
        serverModifying = false;
        editPk = '';
        editDomainname = '';
        editIp = '';
        editPort = '';
        editAllowedGroups = [];
        editSitePk = '';
        editNfsIp = '';
        editLabPk = '';
        originalLab = null;
        editScratchDir = '/scratch';
        editPurgeDays = 0;
        editHomeRemovalDays = 0;
        formError = null;
        editStorage = false;
        editIgpu = false;
        serverModal = true;
    }

    function openEditModal(server) {
        addServerType = server.server_type;
        serverModifying = true;
        editPk = server.pk;
        editDomainname = server.domainname;
        editIp = server.ip;
        editPort = server.port || '';
        editAllowedGroups = server.allowed_groups ? [...server.allowed_groups] : [];
        editSitePk = server.site_pk ?? '';
        editNfsIp = server.nfs_ip ?? '';
        editLabPk = server.lab_group_pk ?? '';
        originalLab = server.lab_group_pk != null ? { pk: server.lab_group_pk, name: server.lab_group ?? '' } : null;
        editScratchDir = server.scratch_dir || '/scratch';
        editPurgeDays = server.scratch_purge_days ?? 0;
        editHomeRemovalDays = server.home_removal_days ?? 0;
        editIgpu = !!server.stats_igpu;
        editStorage = !!server.storage;
        formError = null;
        serverModal = true;
    }

    async function handleSubmit(event) {
        event.preventDefault();
        formError = null;

        const domainname = editDomainname.trim();
        const ip = editIp.trim();
        const port = editPort === '' || editPort === null ? undefined : Number(editPort);
        if (!domainname) {
            formError = i18n.t('admin.servers.error_domainname');
            return;
        }
        if (!validIp(ip)) {
            formError = i18n.t('admin.servers.error_ip');
            return;
        }
        if (isClient(addServerType) && port !== undefined && !(Number.isInteger(port) && port >= 1 && port <= 65535)) {
            formError = i18n.t('admin.servers.error_port');
            return;
        }
        const nfsIp = editNfsIp.trim();
        if (nfsIp !== '') {
            if (!validIp(nfsIp)) {
                formError = i18n.t('common.error.invalid_ip');
                return;
            }
            if (!selectedSite || ipInCidr(nfsIp, selectedSite.nfs_subnet) === false) {
                formError = i18n.t('common.error.nfs_ip_not_in_site');
                return;
            }
        }
        const scratchDir = editScratchDir.trim();
        const purgeDays = Number(editPurgeDays === '' || editPurgeDays === null ? 0 : editPurgeDays);
        if (isClient(addServerType)) {
            if (!validScratchDir(scratchDir)) {
                formError = i18n.t('common.error.invalid_scratch_dir');
                return;
            }
            if (!(Number.isInteger(purgeDays) && purgeDays >= 0 && purgeDays <= 3650)) {
                formError = i18n.t('common.error.invalid_purge_days');
                return;
            }
        }

        const body = {
            domainname,
            ip,
            server_type: addServerType,
            allowed_groups: editAllowedGroups.join(', '),
        };
        if (isClient(addServerType) && port !== undefined) body.port = port;
        body.site_pk = editSitePk === '' ? null : Number(editSitePk);
        body.nfs_ip = nfsIp;
        if (isClient(addServerType)) {
            // an owner lab that is no longer among the allowed groups is cleared
            body.lab_group_pk = selectedLab ? Number(selectedLab.pk) : null;
            body.scratch_dir = scratchDir;
            body.scratch_purge_days = purgeDays;
            body.stats_igpu = editIgpu;
            body.storage = editStorage;
        }
        if (addServerType === 'storage') {
            const homeDays = Number(editHomeRemovalDays === '' || editHomeRemovalDays === null ? 0 : editHomeRemovalDays);
            if (!(Number.isInteger(homeDays) && homeDays >= 0 && homeDays <= 3650)) {
                formError = i18n.t('common.error.invalid_purge_days');
                return;
            }
            body.home_removal_days = homeDays;
        }
        if (serverModifying) body.pk = Number(editPk);

        const response = await post('server', body);
        if (!response.ok) {
            formError = errorText(i18n, response.data?.error, 'admin.servers.error', response.status);
            return;
        }
        serverModal = false;
        refreshServers();
        // a new server's key is returned exactly once
        if (!serverModifying && response.data?.api_key) {
            showApiKey(response.data.api_key);
        }
    }

    let selectedSite = $derived(editSitePk === '' ? null : sites.find(site => Number(site.pk) === Number(editSitePk)) ?? null);
    // owner lab candidates: the groups the server is restricted to
    let labOptions = $derived(editAllowedGroups.map(name => {
        const group = allGroups.find(g => g.name === name);
        if (group) return { pk: group.pk, name: group.name };
        return originalLab && originalLab.name === name ? originalLab : null;
    }).filter(g => g !== null));
    let selectedLab = $derived(editLabPk === '' ? null : labOptions.find(g => Number(g.pk) === Number(editLabPk)) ?? null);
    let nfsIpOutside = $derived(selectedSite !== null && editNfsIp.trim() !== '' && ipInCidr(editNfsIp.trim(), selectedSite.nfs_subnet) === false);

    // '' = every server, '-' = shared (no owner group), otherwise a group name
    let scope = $state('');
    let scopeGroups = $derived([...new Set((servers ?? [])
        .filter(s => s.server_type !== 'storage')
        .flatMap(s => [s.lab_group, ...(s.allowed_groups ?? [])])
        .filter(Boolean))].sort());
    /** @param {any} s */
    function inScope(s) {
        if (scope === '') return true;
        if (scope === '-') return !s.lab_group_pk;
        return s.lab_group === scope || (s.allowed_groups ?? []).includes(scope);
    }
    let computeServers = $derived(servers ? servers.filter(s => s.server_type === 'compute' && inScope(s)) : null);
    let desktopServers = $derived(servers ? servers.filter(s => s.server_type === 'desktop' && inScope(s)) : null);
    let storageServers = $derived(servers ? servers.filter(s => s.server_type === 'storage') : null);
</script>

<Modal bind:open={serverModal} size="md" autoclose={false} class="w-full">
    <form id="server-form" class="space-y-4" onsubmit={handleSubmit}>
        <h3 class="mb-4 text-xl font-medium text-gray-900 dark:text-white">{i18n.t(`admin.servers.${serverModifying ? 'edit' : 'add'}_${addServerType}`)}</h3>
        <div class="flex gap-3 mb-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.servers.domainname')}</span>
                <Input type="text" name="domainname" bind:value={editDomainname} placeholder="node1.example.com" />
            </Label>
            <Label class="w-full space-y-2">
                <span>IP</span>
                <Input type="text" name="ip" bind:value={editIp} placeholder="10.0.0.11" />
            </Label>
            {#if isClient(addServerType)}
            <Label class="space-y-2" style="min-width:100px">
                <span>{i18n.t('admin.servers.ssh_port')}</span>
                <Input type="number" name="port" min="1" max="65535" placeholder="22" bind:value={editPort} />
            </Label>
            {/if}
        </div>
        {#if serverModifying && isClient(addServerType)}
        <div class="mb-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.enroll.type')}</span>
                <Select name="server_type" bind:value={addServerType}>
                    <option value="compute">{i18n.t('admin.enroll.type_compute')}</option>
                    <option value="desktop">{i18n.t('admin.enroll.type_desktop')}</option>
                </Select>
            </Label>
        </div>
        {/if}
        <div class="mb-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.allowed_groups_hint')}</span>
                <GroupSelector groups={allGroups} bind:selected={editAllowedGroups} />
            </Label>
        </div>
        <div class="flex gap-3 mb-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.servers.site')}</span>
                <Select name="site_pk" bind:value={editSitePk}>
                    <option value="">{i18n.t('admin.servers.no_site')}</option>
                    {#each sites as site (site.pk)}
                    <option value={site.pk}>{site.name} ({site.nfs_subnet})</option>
                    {/each}
                </Select>
            </Label>
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.servers.nfs_ip')}</span>
                <Input type="text" name="nfs_ip" bind:value={editNfsIp} placeholder={selectedSite ? selectedSite.nfs_subnet.replace(/\/\d+$/, '') : ''} disabled={editSitePk === '' && editNfsIp === ''} />
            </Label>
        </div>
        <p class="text-sm {nfsIpOutside ? 'text-red-600' : 'text-gray-500'}">{selectedSite ? i18n.t('admin.servers.nfs_ip_hint', { subnet: selectedSite.nfs_subnet }) : i18n.t('admin.servers.no_site_hint')}</p>
        {#if isClient(addServerType)}
        <div class="mb-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.servers.owner_lab')}</span>
                <Select name="lab_group_pk" bind:value={editLabPk} disabled={labOptions.length === 0 && editLabPk === ''}>
                    <option value="">{i18n.t('admin.servers.no_owner_lab')}</option>
                    {#each labOptions as lab (lab.pk)}
                    <option value={lab.pk}>{lab.name}</option>
                    {/each}
                </Select>
            </Label>
            <p class="mt-2 text-sm text-gray-500">{labOptions.length === 0 ? i18n.t('admin.servers.owner_lab_needs_groups') : i18n.t('admin.servers.owner_lab_hint')}</p>
            {#if selectedLab}
            <Alert color="red" class="mt-3">
                <p class="font-semibold">{i18n.t('admin.servers.owner_lab_warning_title')}</p>
                <p class="mt-1">{i18n.t('admin.servers.owner_lab_warning', { lab: selectedLab.name })}</p>
            </Alert>
            {:else if editLabPk !== ''}
            <Alert color="yellow" class="mt-3">{i18n.t('admin.servers.owner_lab_dropped')}</Alert>
            {/if}
        </div>
        <div class="flex gap-3 mb-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.servers.scratch_dir')}</span>
                <Input type="text" name="scratch_dir" bind:value={editScratchDir} placeholder="/scratch" />
            </Label>
            <Label class="space-y-2" style="min-width:160px">
                <span>{i18n.t('admin.servers.scratch_purge_days')}</span>
                <Input type="number" name="scratch_purge_days" min="0" max="3650" step="1" bind:value={editPurgeDays} />
            </Label>
        </div>
        <p class="text-sm text-gray-500">{i18n.t('admin.servers.scratch_hint')}</p>
        <details class="mb-3">
            <summary class="cursor-pointer text-sm">{i18n.t('admin.nfs.advanced')}</summary>
            <label class="mt-2 flex items-center gap-2 text-sm">
                <input type="checkbox" bind:checked={editIgpu} class="rounded" />
                <span>{i18n.t('admin.servers.stats_igpu')}</span>
            </label>
            <label class="mt-2 flex items-center gap-2 text-sm">
                <input type="checkbox" bind:checked={editStorage} class="rounded" />
                <span>{i18n.t('admin.servers.storage_role')}</span>
            </label>
        </details>
        {/if}
        {#if addServerType === 'storage'}
        <Label class="space-y-2 mb-3" style="max-width:240px">
            <span>{i18n.t('admin.servers.home_removal_days')}</span>
            <Input type="number" name="home_removal_days" min="0" max="3650" step="1" bind:value={editHomeRemovalDays} />
        </Label>
        {/if}
        <p class="text-sm text-gray-500">{i18n.t('admin.servers.hint')}</p>
        <div class="mb-5">
            {#if formError}
            {#key formError}
            <Alert color="red" dismissable>{formError}</Alert>
            {/key}
            {/if}
        </div>
    </form>
    {#snippet footer()}
        <Button color="blue" type="submit" form="server-form">{serverModifying?i18n.t('admin.servers.submit_edit'):i18n.t('common.add')}</Button>
        <Button color="alternative" onclick={() => serverModal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    {#if notice}
    {#key notice}
    <Alert color={notice.color} dismissable>{notice.text}</Alert>
    {/key}
    {/if}
    <div class="flex items-center gap-2">
        <Label for="server-scope" class="whitespace-nowrap">{i18n.t('admin.servers.scope')}</Label>
        <Select id="server-scope" class="w-56" bind:value={scope}>
            <option value="">{i18n.t('common.all')}</option>
            <option value="-">{i18n.t('admin.servers.shared')}</option>
            {#each scopeGroups as g}
            <option value={g}>{g}</option>
            {/each}
        </Select>
    </div>
    {@render clientCard('compute', computeServers)}
    {@render clientCard('desktop', desktopServers)}
    {#if scope === ''}
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <div class="flex justify-between">
            <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t('admin.servers.storage')}</h5>
            <Button class="h-10 w-10" size="xs" color="blue" onclick={() => openAddModal('storage')}><Icon name="plus" /></Button>
        </div>
        <Table class="text-center">
            <TableHead>
                <TableHeadCell>{i18n.t('admin.servers.domainname')}</TableHeadCell>
                <TableHeadCell>IP</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.site')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.temperature')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.cpu')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.memory')}</TableHeadCell>
                <TableHeadCell>GPU</TableHeadCell>
                <TableHeadCell width="100px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !storageServers}
                <TableBodyRow>
                    <TableBodyCell colspan="8" class="text-center">{i18n.t('admin.servers.loading')}</TableBodyCell>
                </TableBodyRow>
                {:else if storageServers.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="8" class="text-center">{i18n.t('admin.servers.no_storage')}</TableBodyCell>
                </TableBodyRow>
                {:else}
                {#each storageServers as server}
                <TableBodyRow>
                    <TableBodyCell>{server.domainname}</TableBodyCell>
                    <TableBodyCell>{server.ip}</TableBodyCell>
                    <TableBodyCell>{@render siteCell(server)}</TableBodyCell>
                    <StatsCells stats={stats[server.pk]} onwake={server.wakeable ? () => wakeServer(server) : null} />
                    <TableBodyCell>
                        <div class="flex gap-1 justify-center">
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('admin.servers.access')} aria-label={i18n.t('admin.servers.access')} onclick={() => openAccess(server)}><Icon name="shield" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0" onclick={() => openEditModal(server)}><Icon name="edit" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('admin.servers.rotate_key')} aria-label={i18n.t('admin.servers.rotate_key')} onclick={() => askRotate(server)}><Icon name="key" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0" onclick={() => deleteServer(server.pk)}><Icon name="trash-bin" class="w-4 h-4" /></Button>
                        </div>
                    </TableBodyCell>
                </TableBodyRow>
                {/each}
                {/if}
            </TableBody>
        </Table>
    </Card>
    {/if}
    <VpnHosts groups={allGroups} admin filter={h => scope === '' || (scope === '-' ? !h.lab_group_pk : h.lab_group === scope || (h.allowed_groups ?? []).includes(scope))} />
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <h5 class="mb-4 text-xl font-bold leading-none text-gray-900 dark:text-white">{i18n.t('admin.servers.alerts')}</h5>
        <form class="flex flex-wrap items-end gap-3" onsubmit={saveAlerts}>
            <Label class="space-y-2" style="width:180px">
                <span>{i18n.t('admin.servers.alert_offline')}</span>
                <Input type="number" min="0" max="10080" step="1" bind:value={alertOffline} />
            </Label>
            <Label class="space-y-2" style="width:180px">
                <span>{i18n.t('admin.servers.alert_gpu_temp')}</span>
                <Input type="number" min="0" max="120" step="1" bind:value={alertGpuTemp} />
            </Label>
            <Button type="submit" color="blue">{i18n.t('common.save')}</Button>
            {#if alertMsg}<span class="text-sm">{alertMsg}</span>{/if}
        </form>
    </Card>
</div>

{#snippet clientCard(type, list)}
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <div class="flex justify-between">
            <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t(`admin.servers.${type}`)}</h5>
            <Button class="h-10 w-10" size="xs" color="blue" onclick={() => openAddModal(type)}><Icon name="plus" /></Button>
        </div>
        <Table class="text-center">
            <TableHead>
                <TableHeadCell>{i18n.t('admin.servers.domainname')}</TableHeadCell>
                <TableHeadCell>IP</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.ssh_port')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.allowed_groups')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.site')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.owner_lab')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.temperature')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.cpu')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.memory')}</TableHeadCell>
                <TableHeadCell>GPU</TableHeadCell>
                <TableHeadCell width="100px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !list}
                <TableBodyRow>
                    <TableBodyCell colspan="11" class="text-center">{i18n.t('admin.servers.loading')}</TableBodyCell>
                </TableBodyRow>
                {:else if list.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="11" class="text-center">{i18n.t(`admin.servers.no_${type}`)}</TableBodyCell>
                </TableBodyRow>
                {:else}
                {#each list as server}
                <TableBodyRow>
                    <TableBodyCell>{server.domainname}{#if server.storage}<span class="ml-1 rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-700">{i18n.t('admin.servers.storage_badge')}</span>{/if}</TableBodyCell>
                    <TableBodyCell>{server.ip}</TableBodyCell>
                    <TableBodyCell>{server.port || '-'}</TableBodyCell>
                    <TableBodyCell>{server.allowed_groups && server.allowed_groups.length > 0 ? server.allowed_groups.join(', ') : i18n.t('common.all')}</TableBodyCell>
                    <TableBodyCell>{@render siteCell(server)}</TableBodyCell>
                    <TableBodyCell>
                        {#if server.lab_group}
                        <span class="rounded bg-red-100 px-2 py-0.5 text-xs font-semibold text-red-700" title={i18n.t('admin.servers.owner_lab_sudo_title')}>{server.lab_group}</span>
                        {:else}
                        <span class="text-gray-400">{i18n.t('admin.servers.shared')}</span>
                        {/if}
                    </TableBodyCell>
                    <StatsCells stats={stats[server.pk]} onwake={server.wakeable ? () => wakeServer(server) : null} />
                    <TableBodyCell>
                        <div class="flex gap-1 justify-center">
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('admin.servers.access')} aria-label={i18n.t('admin.servers.access')} onclick={() => openAccess(server)}><Icon name="shield" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0" onclick={() => openEditModal(server)}><Icon name="edit" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('admin.servers.rotate_key')} aria-label={i18n.t('admin.servers.rotate_key')} onclick={() => askRotate(server)}><Icon name="key" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0" onclick={() => deleteServer(server.pk)}><Icon name="trash-bin" class="w-4 h-4" /></Button>
                        </div>
                    </TableBodyCell>
                </TableBodyRow>
                {/each}
                {/if}
            </TableBody>
        </Table>
    </Card>
{/snippet}

{#snippet siteCell(server)}
    {#if server.site_name}
    <div>{server.site_name}</div>
    {#if server.nfs_ip}<div class="text-xs text-gray-400">{server.nfs_ip}</div>{/if}
    {:else}
    <span class="text-gray-400">-</span>
    {/if}
{/snippet}

<Modal bind:open={apiKeyModal} size="sm" autoclose={false} dismissable={false}>
    <h3 class="mb-4 text-xl font-medium text-gray-900 dark:text-white">{i18n.t('admin.servers.api_key')}</h3>
    <Alert color="yellow" class="mb-4">{i18n.t('admin.servers.api_key_once')}</Alert>
    <code class="block w-full p-3 text-sm bg-gray-100 dark:bg-gray-800 rounded-lg break-all select-all">{apiKeyValue}</code>
    {#if apiKeyCopied}
    <p class="text-sm text-green-700">{i18n.t('admin.servers.api_key_copied')}</p>
    {/if}
    {#snippet footer()}
        <Button color="blue" onclick={copyApiKey}>{i18n.t('common.copy')}</Button>
        <Button color="alternative" onclick={closeApiKey}>{i18n.t('user.close')}</Button>
    {/snippet}
</Modal>

<Modal title={accessTarget ? `${i18n.t('admin.servers.access')}: ${accessTarget.domainname}` : ''} bind:open={accessModal} size="md" autoclose={false}>
    <Label class="space-y-2">
        <span>{i18n.t('admin.servers.access_groups')}</span>
        <GroupSelector groups={allGroups} bind:selected={accessGroups} />
    </Label>
    {#if accessError}
    <Alert color="red">{accessError}</Alert>
    {/if}
    {#snippet footer()}
        <Button color="blue" onclick={saveAccess}>{i18n.t('common.save')}</Button>
        <Button color="alternative" onclick={() => accessModal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={rotateModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12 dark:text-gray-200" />
        <h3 class="mb-5 text-lg font-normal text-gray-500 dark:text-gray-400">{i18n.t('admin.servers.rotate_confirm', { name: rotateTarget?.domainname ?? '' })}</h3>
        <Button color="red" onclick={rotateKey}>{i18n.t('common.yes')}</Button>
        <Button color="alternative">{i18n.t('common.no')}</Button>
    </div>
</Modal>
