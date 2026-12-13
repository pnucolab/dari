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
    import { validCidr, validEndpoint, formatDate } from '#lib/utils.js';

    import { onMount, onDestroy } from 'svelte';

    const i18n = get();

    /** a satellite counts as online when it was seen within this many milliseconds */
    const ONLINE_MS = 3 * 60 * 1000;

    let sites = $state(null);
    let now = $state(Date.now());
    /** @type {ReturnType<typeof setInterval> | undefined} */
    let refreshInterval;

    let siteModal = $state(false);
    let editPk = $state(null);
    let editName = $state('');
    let editSubnet = $state('');
    let editEndpoint = $state('');
    /** @type {string | null} translated error message */
    let formError = $state(null);

    let deleteModal = $state(false);
    let deleteTarget = $state(null);
    /** @type {string | null} */
    let listError = $state(null);

    // the site API key is shown only once: right after creating a site or rotating its key
    let apiKeyModal = $state(false);
    let apiKeyValue = $state('');
    let apiKeyCopied = $state(false);
    /** true right after creating the site (setup steps), false after a rotation (update steps) */
    let apiKeyIsNew = $state(true);
    let rotateModal = $state(false);
    let rotateTarget = $state(null);

    onMount(() => {
        refreshSites();
        refreshInterval = setInterval(refreshSites, 30000);
    });

    onDestroy(() => clearInterval(refreshInterval));

    async function refreshSites() {
        const response = await apiGet('sites');
        if (response.ok) sites = response.data;
        else sites = sites ?? [];
        now = Date.now();
    }

    /** @param {any} site @returns {'online' | 'offline' | 'never'} */
    function satelliteStatus(site) {
        if (!site.last_seen) return 'never';
        const seen = new Date(site.last_seen).getTime();
        if (Number.isNaN(seen)) return 'never';
        return now - seen < ONLINE_MS ? 'online' : 'offline';
    }

    const STATUS_CLASS = {
        online: 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-300',
        offline: 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-300',
        never: 'bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300',
    };

    /** @param {string | null | undefined} fingerprint sha256 hex @returns {string[]} byte pairs */
    function fingerprintBytes(fingerprint) {
        const hex = String(fingerprint ?? '').replace(/[^0-9A-Fa-f]/g, '').toUpperCase();
        return hex.match(/.{1,2}/g) ?? [];
    }

    /** first 8 bytes, e.g. `AB:CD:…:89…` */
    function shortFingerprint(fingerprint) {
        const bytes = fingerprintBytes(fingerprint);
        return bytes.slice(0, 8).join(':') + (bytes.length > 8 ? '…' : '');
    }

    function openModal(site = null) {
        editPk = site?.pk ?? null;
        editName = site?.name ?? '';
        editSubnet = site?.nfs_subnet ?? '';
        editEndpoint = site?.endpoint ?? '';
        formError = null;
        siteModal = true;
    }

    async function handleSubmit(event) {
        event.preventDefault();
        formError = null;
        const name = editName.trim();
        const nfs_subnet = editSubnet.trim();
        const endpoint = editEndpoint.trim();
        if (!name) {
            formError = i18n.t('admin.sites.error_name');
            return;
        }
        if (!validCidr(nfs_subnet)) {
            formError = i18n.t('common.error.invalid_subnet');
            return;
        }
        if (endpoint !== '' && !validEndpoint(endpoint)) {
            formError = i18n.t('common.error.invalid_endpoint');
            return;
        }
        const body = { name, nfs_subnet, endpoint };
        const creating = editPk === null;
        if (!creating) body.pk = Number(editPk);
        const response = await post('site', body);
        if (!response.ok) {
            formError = errorText(i18n, response.data?.error, 'admin.sites.error', response.status);
            return;
        }
        siteModal = false;
        if (creating && response.data?.api_key) showApiKey(response.data.api_key, true);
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

    function showApiKey(key, isNew) {
        apiKeyValue = key || '';
        apiKeyIsNew = isNew;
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

    function askRotate(site) {
        rotateTarget = site;
        rotateModal = true;
    }

    async function rotateKey() {
        const site = rotateTarget;
        rotateModal = false;
        rotateTarget = null;
        if (!site) return;
        listError = null;
        const response = await post('site/rotate-key', { pk: Number(site.pk) });
        if (response.ok && response.data?.api_key) {
            showApiKey(response.data.api_key, !site.has_key);
        } else {
            listError = errorText(i18n, response.data?.error, 'admin.sites.rotate_error', response.status);
        }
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
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.sites.endpoint')}</span>
            <Input type="text" name="endpoint" bind:value={editEndpoint} placeholder="site1.example.org:51820" autocomplete="off" />
        </Label>
        <p class="text-sm text-gray-500">{i18n.t('admin.sites.endpoint_hint')}</p>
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

<Modal bind:open={apiKeyModal} size="sm" autoclose={false} dismissable={false}>
    <h3 class="mb-4 text-xl font-medium text-gray-900 dark:text-white">{i18n.t('admin.sites.api_key')}</h3>
    <Alert color="yellow" class="mb-4">{i18n.t('admin.sites.api_key_once')}</Alert>
    <code class="block w-full p-3 text-sm bg-gray-100 dark:bg-gray-800 rounded-lg break-all select-all">{apiKeyValue}</code>
    {#if apiKeyCopied}
    <p class="mt-1 text-sm text-green-700">{i18n.t('admin.sites.api_key_copied')}</p>
    {/if}
    <div class="mt-4 text-sm text-gray-600 dark:text-gray-300">
        <p class="mb-2 font-medium">{i18n.t(apiKeyIsNew ? 'admin.sites.setup_title' : 'admin.sites.update_title')}</p>
        <ol class="list-decimal space-y-1 ps-5">
            {#if apiKeyIsNew}
            <li>{i18n.t('admin.sites.setup_step_copy')}</li>
            {/if}
            <li>{i18n.t('admin.sites.setup_step_env')} <code class="px-1 bg-gray-100 dark:bg-gray-800 rounded">DARI_SITE_KEY=…</code></li>
            <li>{i18n.t('admin.sites.setup_step_up')} <code class="px-1 bg-gray-100 dark:bg-gray-800 rounded">docker compose up -d</code></li>
        </ol>
    </div>
    {#snippet footer()}
        <Button color="blue" onclick={copyApiKey}>{i18n.t('common.copy')}</Button>
        <Button color="alternative" onclick={closeApiKey}>{i18n.t('user.close')}</Button>
    {/snippet}
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={rotateModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12 dark:text-gray-200" />
        <h3 class="mb-5 text-lg font-normal text-gray-500 dark:text-gray-400">{i18n.t(rotateTarget?.has_key === false ? 'admin.sites.create_key_confirm' : 'admin.sites.rotate_confirm', { name: rotateTarget?.name ?? '' })}</h3>
        <Button color="red" onclick={rotateKey}>{i18n.t('common.yes')}</Button>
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
                <TableHeadCell>{i18n.t('admin.sites.satellite')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.sites.endpoint_short')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.sites.wg_address')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.sites.replica_ca')}</TableHeadCell>
                <TableHeadCell width="140px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !sites}
                <TableBodyRow>
                    <TableBodyCell colspan="8" class="text-center">{i18n.t('admin.sites.loading')}</TableBodyCell>
                </TableBodyRow>
                {:else if sites.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="8" class="text-center">{i18n.t('admin.sites.none')}</TableBodyCell>
                </TableBodyRow>
                {:else}
                {#each sites as site (site.pk)}
                {@const status = satelliteStatus(site)}
                <TableBodyRow>
                    <TableBodyCell>{site.name}</TableBodyCell>
                    <TableBodyCell><code>{site.nfs_subnet}</code></TableBodyCell>
                    <TableBodyCell>{site.server_count ?? 0}</TableBodyCell>
                    <TableBodyCell>
                        <span class="inline-block px-2 py-0.5 rounded text-xs font-medium {STATUS_CLASS[status]}">{i18n.t(`admin.sites.status_${status}`)}</span>
                        {#if site.last_seen}
                        <div class="mt-1 text-xs text-gray-400">{i18n.t('admin.sites.last_seen', { at: formatDate(site.last_seen) })}</div>
                        {/if}
                        {#if site.has_key === false}
                        <div class="mt-1 text-xs text-yellow-600">{i18n.t('admin.sites.no_key')}</div>
                        {/if}
                    </TableBodyCell>
                    <TableBodyCell>{#if site.endpoint}<code class="text-xs">{site.endpoint}</code>{:else}-{/if}</TableBodyCell>
                    <TableBodyCell>{#if site.wg_address}<code class="text-xs">{site.wg_address}</code>{:else}-{/if}</TableBodyCell>
                    <TableBodyCell>
                        {#if site.ldap_ca_fingerprint}
                        <code class="text-xs" title={`SHA-256 ${fingerprintBytes(site.ldap_ca_fingerprint).join(':')}`}>{shortFingerprint(site.ldap_ca_fingerprint)}</code>
                        {#if site.replica_uri}
                        <div class="mt-1 text-xs text-gray-400 break-all">{site.replica_uri}</div>
                        {/if}
                        {:else}
                        <span class="text-xs">{i18n.t('admin.sites.not_registered')}</span>
                        {/if}
                    </TableBodyCell>
                    <TableBodyCell>
                        <div class="flex gap-1 justify-center">
                            <Button size="sm" color="alternative" class="border-0" aria-label={i18n.t('common.edit')} onclick={() => openModal(site)}><Icon name="edit" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('admin.sites.rotate_key')} aria-label={i18n.t('admin.sites.rotate_key')} onclick={() => askRotate(site)}><Icon name="key" class="w-4 h-4" /></Button>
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
