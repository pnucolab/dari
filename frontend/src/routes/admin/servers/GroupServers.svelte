<script>
    import VpnHosts from '#lib/components/VpnHosts.svelte';
    import StatsCells from '#lib/components/StatsCells.svelte';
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
        Textarea,
        Icon,
    } from '#lib/components/ui/index.js';
    import GroupSelector from '#lib/components/GroupSelector.svelte';
    import PackageStatus from '#lib/components/PackageStatus.svelte';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post, del, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { validIp, validScratchDir, formatDate, PACKAGE_RE, MAX_PACKAGES } from '#lib/utils.js';
    import { onMount, onDestroy } from 'svelte';

    const i18n = get();

    /** @type {any[] | null} */
    let servers = $state(null);
    let stats = $state({});
    /** @type {any[]} the groups this admin manages */
    let myGroups = $state([]);
    /** @type {any[] | null} */
    let history = $state(null);
    /** @type {string | null} */
    let pageError = $state(null);
    /** @type {string | null} */
    let pageOk = $state(null);
    let timer;

    /** @type {number[]} */
    let selected = $state([]);
    let allSelected = $derived(shown.length > 0 && shown.every(s => selected.includes(s.pk)));

    onMount(() => {
        refresh();
        refreshGroups();
        refreshStats();
        refreshHistory();
        timer = setInterval(refreshStats, 5000);
    });
    onDestroy(() => timer && clearInterval(timer));

    async function refresh() {
        const r = await apiGet('lab/servers');
        if (r.ok && Array.isArray(r.data)) {
            servers = r.data;
            selected = selected.filter(pk => r.data.some(s => s.pk === pk));
        } else {
            servers = servers ?? [];
            pageError = errorText(i18n, r.data?.error, 'admin.servers.error', r.status);
        }
    }
    async function refreshStats() {
        const r = await apiGet('lab/servers/stats');
        if (r.ok) stats = r.data;
    }

    /** @type {{ color: 'green' | 'red', text: string } | null} */
    let wakeNotice = $state(null);
    /** @param {any} srv */
    async function wakeServer(srv) {
        const r = await post('lab/server/wake', { pk: srv.pk });
        wakeNotice = r.ok
            ? { color: 'green', text: i18n.t('admin.servers.wake_sent', { name: srv.domainname, relay: r.data.relay }) }
            : { color: 'red', text: errorText(i18n, r.data?.error, 'admin.servers.error', r.status) };
    }
    async function refreshGroups() {
        const r = await apiGet('groups');
        if (r.ok && Array.isArray(r.data)) myGroups = r.data;
    }
    async function refreshHistory() {
        const r = await apiGet('package-requests');
        if (r.ok && Array.isArray(r.data)) {
            history = [...r.data].sort((a, b) => String(b.created_at ?? '').localeCompare(String(a.created_at ?? '')) || Number(b.pk) - Number(a.pk));
        } else {
            history = history ?? [];
        }
    }

    /** @param {number} pk */
    function toggle(pk) {
        selected = selected.includes(pk) ? selected.filter(p => p !== pk) : [...selected, pk];
    }
    function toggleAll() {
        selected = allSelected ? [] : shown.map(s => s.pk);
    }
    let selectedServers = $derived((servers ?? []).filter(s => selected.includes(s.pk)));

    // ---- add / edit ----------------------------------------------------------------------
    let serverModal = $state(false);
    /** @type {number | null} */
    let editPk = $state(null);
    let editType = $state('compute');
    let editDomainname = $state('');
    let editIp = $state('');
    let editPort = $state('');
    /** @type {number | ''} */
    let editLab = $state('');
    /** @type {string[]} */
    let editGroups = $state([]);
    let editScratchDir = $state('/scratch');
    /** @type {number | string} */
    let editPurgeDays = $state(0);
    let editIgpu = $state(false);
    /** @type {string | null} */
    let formError = $state(null);
    let saving = $state(false);

    function openAdd() {
        editPk = null;
        editType = 'compute';
        editDomainname = '';
        editIp = '';
        editPort = '';
        editLab = myGroups.length === 1 ? myGroups[0].pk : '';
        editGroups = [];
        editScratchDir = '/scratch';
        editPurgeDays = 0;
        formError = null;
        serverModal = true;
    }

    function openEdit(s) {
        editPk = s.pk;
        editType = s.server_type;
        editDomainname = s.domainname;
        editIp = s.ip;
        editPort = s.port ?? '';
        editLab = s.lab_group_pk ?? '';
        // only the groups this admin manages are edited here (others stay as set)
        editGroups = (s.allowed_groups ?? []).filter(n => myGroups.some(g => g.name === n));
        editScratchDir = s.scratch_dir || '/scratch';
        editPurgeDays = s.scratch_purge_days ?? 0;
        editIgpu = !!s.stats_igpu;
        formError = null;
        serverModal = true;
    }

    /** @param {SubmitEvent} event */
    async function save(event) {
        event.preventDefault();
        formError = null;
        const ip = editIp.trim();
        const port = editPort === '' || editPort === null ? undefined : Number(editPort);
        const purge = Number(editPurgeDays === '' || editPurgeDays === null ? 0 : editPurgeDays);
        if (!editDomainname.trim()) { formError = i18n.t('admin.servers.error_domainname'); return; }
        if (!validIp(ip)) { formError = i18n.t('admin.servers.error_ip'); return; }
        if (port !== undefined && !(Number.isInteger(port) && port >= 1 && port <= 65535)) { formError = i18n.t('admin.servers.error_port'); return; }
        if (editLab === '') { formError = i18n.t('common.error.lab_required'); return; }
        if (!validScratchDir(editScratchDir.trim())) { formError = i18n.t('common.error.invalid_scratch_dir'); return; }
        if (!(Number.isInteger(purge) && purge >= 0 && purge <= 3650)) { formError = i18n.t('common.error.invalid_purge_days'); return; }
        /** @type {Record<string, any>} */
        const body = {
            domainname: editDomainname.trim(),
            ip,
            server_type: editType,
            lab_group_pk: Number(editLab),
            allowed_groups: editGroups.join(','),
            scratch_dir: editScratchDir.trim(),
            scratch_purge_days: purge,
            stats_igpu: editIgpu,
        };
        if (port !== undefined) body.port = port;
        if (editPk !== null) body.pk = editPk;
        saving = true;
        const r = await post('lab/server', body);
        saving = false;
        if (!r.ok) {
            formError = errorText(i18n, r.data?.error, 'admin.servers.error', r.status);
            return;
        }
        serverModal = false;
        refresh();
        if (editPk === null && r.data?.api_key) showApiKey(r.data.api_key);
    }

    // ---- API keys (shown once) -----------------------------------------------------------
    let apiKeyModal = $state(false);
    let apiKeyValue = $state('');
    let apiKeyCopied = $state(false);
    let rotateTarget = $state(null);
    let rotateModal = $state(false);

    function showApiKey(key) {
        apiKeyValue = key;
        apiKeyCopied = false;
        apiKeyModal = true;
    }
    async function copyApiKey() {
        try {
            await navigator.clipboard.writeText(apiKeyValue);
            apiKeyCopied = true;
        } catch {
            // the key is selectable in the box
        }
    }
    function closeApiKey() {
        apiKeyModal = false;
        apiKeyValue = '';
    }
    async function rotateKey() {
        const s = rotateTarget;
        rotateTarget = null;
        if (!s) return;
        const r = await post('lab/server/rotate-key', { pk: s.pk });
        if (r.ok && r.data?.api_key) showApiKey(r.data.api_key);
        else pageError = errorText(i18n, r.data?.error, 'admin.servers.error', r.status);
    }

    // ---- delete (one or the selection) -----------------------------------------------------
    /** @type {any[]} */
    let deleteTargets = $state([]);
    let deleteModal = $state(false);

    async function confirmDelete() {
        const targets = deleteTargets;
        deleteTargets = [];
        const failed = [];
        for (const s of targets) {
            const r = await del(`lab/server${qs({ pk: s.pk })}`);
            if (!r.ok) failed.push(s.domainname);
        }
        pageOk = null;
        pageError = failed.length ? `${i18n.t('admin.servers.error')} (${failed.join(', ')})` : null;
        refresh();
    }

    // ---- packages on the selection ---------------------------------------------------------
    let pkgModal = $state(false);
    let pkgAction = $state('install');
    let pkgText = $state('');
    let pkgReason = $state('');
    let pkgBusy = $state(false);
    /** @type {string | null} */
    let pkgError = $state(null);
    let pkgList = $derived([...new Set(pkgText.split(/[\s,]+/).map(p => p.trim()).filter(Boolean))]);
    let pkgInvalid = $derived(pkgList.filter(p => !PACKAGE_RE.test(p)));

    function openPackages() {
        pkgAction = 'install';
        pkgText = '';
        pkgReason = '';
        pkgError = null;
        pkgModal = true;
    }

    /** @param {SubmitEvent} event */
    async function runPackages(event) {
        event.preventDefault();
        pkgError = null;
        if (pkgList.length === 0) { pkgError = i18n.t('user.lab.error_no_packages'); return; }
        if (pkgInvalid.length > 0) { pkgError = i18n.t('user.lab.invalid_names', { names: pkgInvalid.join(', ') }); return; }
        if (pkgList.length > MAX_PACKAGES) { pkgError = i18n.t('common.error.too_many_packages'); return; }
        pkgBusy = true;
        const failed = [];
        for (const s of selectedServers) {
            const r = await post('package-requests', { server_pk: s.pk, action: pkgAction, packages: pkgList, reason: pkgReason.trim() });
            if (!r.ok) failed.push(`${s.domainname}: ${errorText(i18n, r.data?.error, 'user.lab.request_error', r.status)}`);
        }
        pkgBusy = false;
        if (failed.length) {
            pkgError = failed.join(' / ');
        } else {
            pkgModal = false;
            pageError = null;
            pageOk = i18n.t('user.lab.run_sent');
        }
        refreshHistory();
    }

    let labName = (pk) => myGroups.find(g => Number(g.pk) === Number(pk))?.name ?? '';
    let scope = $state('');
    let shown = $derived((servers ?? []).filter(s => scope === '' || Number(s.lab_group_pk) === Number(scope)));
</script>

<Modal bind:open={serverModal} size="md" autoclose={false} class="w-full">
    <form id="lab-server-form" class="space-y-4" onsubmit={save}>
        <h3 class="mb-4 text-xl font-medium text-gray-900">{i18n.t(`admin.servers.${editPk === null ? 'add' : 'edit'}_${editType}`)}</h3>
        <div class="flex gap-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.servers.domainname')}</span>
                <Input type="text" bind:value={editDomainname} placeholder="node1.example.com" autocomplete="off" />
            </Label>
            <Label class="w-full space-y-2">
                <span>IP</span>
                <Input type="text" bind:value={editIp} placeholder="10.0.0.11" autocomplete="off" />
            </Label>
            <Label class="space-y-2" style="min-width:100px">
                <span>{i18n.t('admin.servers.ssh_port')}</span>
                <Input type="number" min="1" max="65535" placeholder="22" bind:value={editPort} />
            </Label>
        </div>
        <div class="flex gap-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.enroll.type')}</span>
                <Select bind:value={editType}>
                    <option value="compute">{i18n.t('admin.enroll.type_compute')}</option>
                    <option value="desktop">{i18n.t('admin.enroll.type_desktop')}</option>
                </Select>
            </Label>
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.servers.owner_lab')}</span>
                <Select bind:value={editLab}>
                    <option value="" disabled>{i18n.t('common.search_group')}</option>
                    {#each myGroups as g (g.pk)}
                    <option value={g.pk}>{g.name}</option>
                    {/each}
                </Select>
            </Label>
        </div>
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.allowed_groups')}</span>
            <GroupSelector groups={myGroups.filter(g => Number(g.pk) !== Number(editLab))} bind:selected={editGroups} />
        </Label>
        <div class="flex gap-3">
            <Label class="w-full space-y-2">
                <span>{i18n.t('admin.servers.scratch_dir')}</span>
                <Input type="text" bind:value={editScratchDir} placeholder="/scratch" />
            </Label>
            <Label class="space-y-2" style="min-width:160px">
                <span>{i18n.t('admin.servers.scratch_purge_days')}</span>
                <Input type="number" min="0" max="3650" step="1" bind:value={editPurgeDays} />
            </Label>
        </div>
        <details>
            <summary class="cursor-pointer text-sm">{i18n.t('admin.nfs.advanced')}</summary>
            <label class="mt-2 flex items-center gap-2 text-sm">
                <input type="checkbox" bind:checked={editIgpu} class="rounded" />
                <span>{i18n.t('admin.servers.stats_igpu')}</span>
            </label>
        </details>
        {#if formError}
        {#key formError}
        <Alert color="red" dismissable>{formError}</Alert>
        {/key}
        {/if}
    </form>
    {#snippet footer()}
        <Button color="blue" type="submit" form="lab-server-form" disabled={saving}>{editPk === null ? i18n.t('common.add') : i18n.t('common.save')}</Button>
        <Button color="alternative" onclick={() => serverModal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<Modal bind:open={pkgModal} size="md" autoclose={false} class="w-full">
    <form id="lab-pkg-form" class="space-y-4" onsubmit={runPackages}>
        <h3 class="mb-2 text-xl font-medium text-gray-900">{i18n.t('user.lab.request_title')}</h3>
        <div class="flex flex-wrap gap-1">
            {#each selectedServers as s (s.pk)}
            <span class="rounded bg-gray-100 px-2 py-0.5 text-xs text-gray-700">{s.domainname}</span>
            {/each}
        </div>
        <Label class="space-y-2" style="max-width:200px">
            <span>{i18n.t('user.lab.action')}</span>
            <Select bind:value={pkgAction}>
                <option value="install">{i18n.t('common.package.action_install')}</option>
                <option value="remove">{i18n.t('common.package.action_remove')}</option>
            </Select>
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('user.lab.packages')}</span>
            <Input type="text" bind:value={pkgText} placeholder="r-base-dev libhdf5-dev" autocomplete="off" spellcheck="false" />
        </Label>
        <Label class="w-full space-y-2">
            <span>{i18n.t('user.lab.reason')}</span>
            <Textarea rows={2} bind:value={pkgReason} />
        </Label>
        {#if pkgError}
        {#key pkgError}
        <Alert color="red" dismissable>{pkgError}</Alert>
        {/key}
        {/if}
    </form>
    {#snippet footer()}
        <Button color="blue" type="submit" form="lab-pkg-form" disabled={pkgBusy}>{i18n.t('user.lab.submit_run')}</Button>
        <Button color="alternative" onclick={() => pkgModal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<Modal bind:open={apiKeyModal} size="sm" autoclose={false} dismissable={false}>
    <h3 class="mb-4 text-xl font-medium text-gray-900">{i18n.t('admin.servers.api_key')}</h3>
    <Alert color="yellow" class="mb-4">{i18n.t('admin.servers.api_key_once')}</Alert>
    <code class="block w-full p-3 text-sm bg-gray-100 rounded-lg break-all select-all">{apiKeyValue}</code>
    {#if apiKeyCopied}
    <p class="text-sm text-green-700">{i18n.t('admin.servers.api_key_copied')}</p>
    {/if}
    {#snippet footer()}
        <Button color="blue" onclick={copyApiKey}>{i18n.t('common.copy')}</Button>
        <Button color="alternative" onclick={closeApiKey}>{i18n.t('common.close')}</Button>
    {/snippet}
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={rotateModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12" />
        <h3 class="mb-5 text-lg font-normal text-gray-500">{i18n.t('admin.servers.rotate_confirm', { name: rotateTarget?.domainname ?? '' })}</h3>
        <Button color="red" onclick={rotateKey}>{i18n.t('common.yes')}</Button>
        <Button color="alternative" onclick={() => rotateTarget = null}>{i18n.t('common.no')}</Button>
    </div>
</Modal>

<Modal title={i18n.t('common.confirm')} bind:open={deleteModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12" />
        <h3 class="mb-5 text-lg font-normal text-gray-500">{i18n.t('common.confirm_delete')} ({deleteTargets.map(s => s.domainname).join(', ')})</h3>
        <Button color="red" onclick={confirmDelete}>{i18n.t('common.yes')}</Button>
        <Button color="alternative" onclick={() => deleteTargets = []}>{i18n.t('common.no')}</Button>
    </div>
</Modal>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    {#if myGroups.length > 1}
    <div class="flex items-center gap-2">
        <Label for="server-scope" class="whitespace-nowrap">{i18n.t('admin.servers.scope')}</Label>
        <Select id="server-scope" class="w-56" bind:value={scope}>
            <option value="">{i18n.t('common.all')}</option>
            {#each myGroups as g}
            <option value={String(g.pk)}>{g.name}</option>
            {/each}
        </Select>
    </div>
    {/if}
    {#if wakeNotice}
    {#key wakeNotice}
    <Alert color={wakeNotice.color} dismissable>{wakeNotice.text}</Alert>
    {/key}
    {/if}
    {#if pageError || pageOk}
    {#key pageError ?? pageOk}
    <Alert color={pageError ? 'red' : 'green'} dismissable>{pageError ?? pageOk}</Alert>
    {/key}
    {/if}
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <div class="flex justify-between items-start gap-2">
            <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('admin.menu.servers')}</h5>
            <div class="flex gap-2">
                <Button size="sm" color="blue" disabled={selected.length === 0} onclick={openPackages}>{i18n.t('user.lab.request_title')} ({selected.length})</Button>
                <Button size="sm" color="red" outline disabled={selected.length === 0} onclick={() => { deleteTargets = selectedServers; deleteModal = true; }}>{i18n.t('common.delete')} ({selected.length})</Button>
                <Button class="h-10 w-10" size="xs" color="blue" aria-label={i18n.t('common.add')} disabled={myGroups.length === 0} onclick={openAdd}><Icon name="plus" /></Button>
            </div>
        </div>
        <Table class="text-center">
            <TableHead>
                <TableHeadCell width="40px"><input type="checkbox" class="h-4 w-4" checked={allSelected} onchange={toggleAll} aria-label={i18n.t('common.all')} /></TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.domainname')}</TableHeadCell>
                <TableHeadCell>IP</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.enroll.type')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.owner_lab')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.allowed_groups')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.temperature')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.cpu')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.servers.memory')}</TableHeadCell>
                <TableHeadCell>GPU</TableHeadCell>
                <TableHeadCell width="120px">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !servers}
                <TableBodyRow><TableBodyCell colspan="11" class="text-center">{i18n.t('admin.servers.loading')}</TableBodyCell></TableBodyRow>
                {:else if servers.length === 0}
                <TableBodyRow><TableBodyCell colspan="11" class="text-center">{i18n.t('admin.servers.no_compute')}</TableBodyCell></TableBodyRow>
                {:else}
                {#each shown as s (s.pk)}
                <TableBodyRow>
                    <TableBodyCell><input type="checkbox" class="h-4 w-4" checked={selected.includes(s.pk)} onchange={() => toggle(s.pk)} aria-label={s.domainname} /></TableBodyCell>
                    <TableBodyCell class="font-medium text-gray-900">{s.domainname}</TableBodyCell>
                    <TableBodyCell>{s.ip}{s.port ? `:${s.port}` : ''}</TableBodyCell>
                    <TableBodyCell>{i18n.t(`admin.enroll.type_${s.server_type}`)}</TableBodyCell>
                    <TableBodyCell>{s.lab_group ?? labName(s.lab_group_pk)}</TableBodyCell>
                    <TableBodyCell class="whitespace-normal">{(s.allowed_groups ?? []).join(', ') || i18n.t('common.all')}</TableBodyCell>
                    <StatsCells stats={stats[s.pk]} onwake={s.wakeable ? () => wakeServer(s) : null} />
                    <TableBodyCell>
                        <div class="flex gap-1 justify-center">
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.edit')} aria-label={i18n.t('common.edit')} onclick={() => openEdit(s)}><Icon name="edit" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('admin.servers.rotate_key')} aria-label={i18n.t('admin.servers.rotate_key')} onclick={() => { rotateTarget = s; rotateModal = true; }}><Icon name="key" class="w-4 h-4" /></Button>
                            <Button size="sm" color="alternative" class="border-0" title={i18n.t('common.delete')} aria-label={i18n.t('common.delete')} onclick={() => { deleteTargets = [s]; deleteModal = true; }}><Icon name="trash-bin" class="w-4 h-4" /></Button>
                        </div>
                    </TableBodyCell>
                </TableBodyRow>
                {/each}
                {/if}
            </TableBody>
        </Table>
    </Card>

    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <div class="flex justify-between items-center mb-4">
            <h5 class="text-2xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.requests_title')}</h5>
            <Button size="sm" color="alternative" onclick={refreshHistory}>{i18n.t('user.lab.refresh')}</Button>
        </div>
        <div class="max-h-[36rem] overflow-y-auto">
            <Table>
                <TableHead>
                    <TableHeadCell>{i18n.t('user.lab.request')}</TableHeadCell>
                    <TableHeadCell>{i18n.t('user.lab.status')}</TableHeadCell>
                </TableHead>
                <TableBody class="divide-y">
                    {#if !history}
                    <TableBodyRow><TableBodyCell colspan="2" class="text-center">{i18n.t('user.log_loading')}</TableBodyCell></TableBodyRow>
                    {:else if history.length === 0}
                    <TableBodyRow><TableBodyCell colspan="2" class="text-center">{i18n.t('user.lab.requests_none')}</TableBodyCell></TableBodyRow>
                    {:else}
                    {#each history as h (h.pk)}
                    <TableBodyRow>
                        <TableBodyCell class="align-top whitespace-normal">
                            <div class="text-xs font-normal text-gray-500">{h.created_at ? formatDate(h.created_at) : '-'} · {h.server} · {h.requester ?? '-'}</div>
                            <div><span class="font-semibold">{i18n.t(`common.package.action_${h.action}`)}</span>: <code class="break-all">{(h.packages ?? []).join(' ')}</code></div>
                            {#if h.reason}<div class="mt-1 text-xs font-normal text-gray-500 whitespace-pre-wrap">{h.reason}</div>{/if}
                        </TableBodyCell>
                        <TableBodyCell class="align-top whitespace-normal"><PackageStatus request={h} /></TableBodyCell>
                    </TableBodyRow>
                    {/each}
                    {/if}
                </TableBody>
            </Table>
        </div>
    </Card>
    {#if myGroups.length > 0}
    <VpnHosts groups={myGroups} filter={h => scope === '' || Number(h.lab_group_pk) === Number(scope)} />
    {/if}
</div>
