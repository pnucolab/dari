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
    import GroupSelector from '#lib/components/GroupSelector.svelte';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post, del, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { validIp } from '#lib/utils.js';

    import { onMount, onDestroy } from 'svelte';

    const i18n = get();

    let servers = $state(null);
    let stats = $state({});
    let allGroups = $state([]);
    let refreshInterval;

    let addServerType = $state('compute');
    let serverModal = $state(false);
    let serverModifying = $state(false);

    let editPk = $state('');
    let editDomainname = $state('');
    let editIp = $state('');
    let editPort = $state('');
    let editAllowedGroups = $state([]);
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
        refreshStats();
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

    async function refreshGroups() {
        const response = await apiGet('groups');
        if (response.ok) allGroups = response.data;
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
        formError = null;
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
        if (addServerType === 'compute' && port !== undefined && !(Number.isInteger(port) && port >= 1 && port <= 65535)) {
            formError = i18n.t('admin.servers.error_port');
            return;
        }

        const body = {
            domainname,
            ip,
            server_type: addServerType,
            allowed_groups: addServerType === 'compute' ? editAllowedGroups.join(', ') : '',
        };
        if (addServerType === 'compute' && port !== undefined) body.port = port;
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

    let computeServers = $derived(servers ? servers.filter(s => s.server_type === 'compute') : null);
    let storageServers = $derived(servers ? servers.filter(s => s.server_type === 'storage') : null);
</script>

<Modal bind:open={serverModal} size="md" autoclose={false} class="w-full">
    <form id="server-form" class="space-y-4" onsubmit={handleSubmit}>
        <h3 class="mb-4 text-xl font-medium text-gray-900 dark:text-white">{i18n.t(`admin.servers.${serverModifying ? 'edit' : 'add'}_${addServerType === 'storage' ? 'storage' : 'compute'}`)}</h3>
        <div class="flex gap-3 mb-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.servers.domainname')}</span>
                <Input type="text" name="domainname" bind:value={editDomainname} placeholder="node1.example.com" />
            </Label>
            <Label class="w-full space-y-2">
                <span>IP</span>
                <Input type="text" name="ip" bind:value={editIp} placeholder="10.0.0.11" />
            </Label>
            {#if addServerType === 'compute'}
            <Label class="space-y-2" style="min-width:100px">
                <span>{i18n.t('admin.servers.ssh_port')}</span>
                <Input type="number" name="port" min="1" max="65535" placeholder="22" bind:value={editPort} />
            </Label>
            {/if}
        </div>
        {#if addServerType === 'compute'}
        <div class="mb-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.allowed_groups_hint')}</span>
                <GroupSelector groups={allGroups} bind:selected={editAllowedGroups} />
            </Label>
        </div>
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
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <div class="flex justify-between">
            <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t('admin.servers.compute')}</h5>
            <Button class="h-10 w-10" size="xs" color="blue" onclick={() => openAddModal('compute')}><Icon name="plus" /></Button>
        </div>
        <Table class="text-center">
            <TableHead>
                <TableHeadCell>{i18n.t('admin.servers.domainname')}</TableHeadCell>
                <TableHeadCell>IP</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.ssh_port')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.allowed_groups')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.api_key')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.temperature')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.cpu')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.memory')}</TableHeadCell>
                <TableHeadCell width="100px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !computeServers}
                <TableBodyRow>
                    <TableBodyCell colspan="9" class="text-center">{i18n.t('admin.servers.loading')}</TableBodyCell>
                </TableBodyRow>
                {:else if computeServers.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="9" class="text-center">{i18n.t('admin.servers.no_compute')}</TableBodyCell>
                </TableBodyRow>
                {:else}
                {#each computeServers as server}
                <TableBodyRow>
                    <TableBodyCell>{server.domainname}</TableBodyCell>
                    <TableBodyCell>{server.ip}</TableBodyCell>
                    <TableBodyCell>{server.port || '-'}</TableBodyCell>
                    <TableBodyCell>{server.allowed_groups && server.allowed_groups.length > 0 ? server.allowed_groups.join(', ') : i18n.t('common.all')}</TableBodyCell>
                    <TableBodyCell><span class="text-xs">{server.has_api_key ? '••••••••' : '-'}</span></TableBodyCell>
                    {#if stats[server.pk]}
                    <TableBodyCell>{stats[server.pk].t}</TableBodyCell>
                    <TableBodyCell>{stats[server.pk].c}</TableBodyCell>
                    <TableBodyCell>{stats[server.pk].m}</TableBodyCell>
                    {:else}
                    <TableBodyCell colspan="3" class="text-center">{i18n.t('admin.servers.no_info')}</TableBodyCell>
                    {/if}
                    <TableBodyCell>
                        <div class="flex gap-1 justify-center">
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
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <div class="flex justify-between">
            <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t('admin.servers.storage')}</h5>
            <Button class="h-10 w-10" size="xs" color="blue" onclick={() => openAddModal('storage')}><Icon name="plus" /></Button>
        </div>
        <Table class="text-center">
            <TableHead>
                <TableHeadCell>{i18n.t('admin.servers.domainname')}</TableHeadCell>
                <TableHeadCell>IP</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.api_key')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.temperature')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.cpu')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.memory')}</TableHeadCell>
                <TableHeadCell width="100px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !storageServers}
                <TableBodyRow>
                    <TableBodyCell colspan="7" class="text-center">{i18n.t('admin.servers.loading')}</TableBodyCell>
                </TableBodyRow>
                {:else if storageServers.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="7" class="text-center">{i18n.t('admin.servers.no_storage')}</TableBodyCell>
                </TableBodyRow>
                {:else}
                {#each storageServers as server}
                <TableBodyRow>
                    <TableBodyCell>{server.domainname}</TableBodyCell>
                    <TableBodyCell>{server.ip}</TableBodyCell>
                    <TableBodyCell><span class="text-xs">{server.has_api_key ? '••••••••' : '-'}</span></TableBodyCell>
                    {#if stats[server.pk]}
                    <TableBodyCell>{stats[server.pk].t}</TableBodyCell>
                    <TableBodyCell>{stats[server.pk].c}</TableBodyCell>
                    <TableBodyCell>{stats[server.pk].m}</TableBodyCell>
                    {:else}
                    <TableBodyCell colspan="3" class="text-center">{i18n.t('admin.servers.no_info')}</TableBodyCell>
                    {/if}
                    <TableBodyCell>
                        <div class="flex gap-1 justify-center">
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
</div>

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

<Modal title={i18n.t('common.confirm')} bind:open={rotateModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12 dark:text-gray-200" />
        <h3 class="mb-5 text-lg font-normal text-gray-500 dark:text-gray-400">{i18n.t('admin.servers.rotate_confirm', { name: rotateTarget?.domainname ?? '' })}</h3>
        <Button color="red" onclick={rotateKey}>{i18n.t('common.yes')}</Button>
        <Button color="alternative">{i18n.t('common.no')}</Button>
    </div>
</Modal>
