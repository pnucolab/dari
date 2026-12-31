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
        Textarea,
        Icon,
    } from '#lib/components/ui/index.js';
    import PackageStatus from '#lib/components/PackageStatus.svelte';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post, del, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { formatDate, PACKAGE_RE, MAX_PACKAGES } from '#lib/utils.js';

    import { onMount } from 'svelte';

    let { data } = $props();

    const i18n = get();

    // a group admin's admin account is named after their Linux user
    let user = $derived(data.admin);
    let labs = $derived(data.labs ?? []);
    let packageServers = $derived(data.packageServers ?? []);
    // own lab's server: runs right away
    let selectedDirect = $derived(packageServers.some(s => String(s.pk) === String(reqServer) && s.direct));

    // nfssudo commands shown as examples (descriptions are translated)
    const EXAMPLES = [
        ['chown', 'nfssudo chown -R minsu /data/lab-a/project'],
        ['chown_group', 'nfssudo chown -R minsu:lab-a /data/lab-a/project'],
        ['chgrp', 'nfssudo chgrp -R lab-a /data/lab-a/shared'],
        ['chmod', 'nfssudo chmod -R g+rwX /data/lab-a/shared'],
        ['chmod_octal', 'nfssudo chmod 2770 /data/lab-a/shared'],
        ['rm', 'nfssudo rm -r /data/lab-a/old-results'],
        ['takeover', 'nfssudo takeover -R /home/minsu/thesis'],
        ['fixperm', 'nfssudo fixperm /data/lab-a/shared'],
        ['log', 'nfssudo log'],
    ];

    // ---- recent activity -------------------------------------------------------------------
    /** @type {number | ''} */
    let activityLab = $state('');
    let activity = $state(null);
    /** @type {string | null} */
    let activityError = $state(null);
    let activityLoading = $state(false);

    async function refreshActivity() {
        if (activityLab === '') {
            activity = [];
            return;
        }
        activityLoading = true;
        activityError = null;
        const response = await apiGet(`lab/activity${qs({ group_pk: activityLab })}`);
        activityLoading = false;
        if (response.ok && Array.isArray(response.data)) {
            activity = response.data;
        } else {
            activity = [];
            activityError = errorText(i18n, response.data?.error, 'user.lab.activity_error', response.status);
        }
    }

    /** @param {Event & { currentTarget: HTMLSelectElement }} event */
    function changeLab(event) {
        activityLab = Number(event.currentTarget.value);
        activity = null;
        refreshActivity();
    }

    // ---- package requests ------------------------------------------------------------------
    let requests = $state(null);
    /** @type {string | null} */
    let requestsError = $state(null);

    /** @type {number | ''} */
    let reqServer = $state('');
    let reqAction = $state('install');
    let reqPackages = $state('');
    let reqReason = $state('');
    let submitting = $state(false);
    /** @type {string | null} */
    let reqError = $state(null);
    let reqSent = $state(false);

    let cancelModal = $state(false);
    let cancelTarget = $state(null);

    onMount(() => {
        if (labs.length > 0) {
            activityLab = labs[0].group_pk;
            refreshActivity();
        } else {
            activity = [];
        }
        if (packageServers.length === 1) reqServer = packageServers[0].pk;
        refreshRequests();
    });

    async function refreshRequests() {
        const response = await apiGet('package-requests');
        if (response.ok && Array.isArray(response.data)) {
            requests = response.data;
            requestsError = null;
        } else {
            requests = requests ?? [];
            requestsError = errorText(i18n, response.data?.error, 'user.lab.requests_error', response.status);
        }
    }

    /** package names typed separated by spaces, commas or new lines */
    let packageList = $derived([...new Set(reqPackages.split(/[\s,]+/).map(p => p.trim()).filter(p => p !== ''))]);
    let invalidPackages = $derived(packageList.filter(p => !PACKAGE_RE.test(p)));

    async function submitRequest(event) {
        event.preventDefault();
        reqError = null;
        reqSent = false;
        if (reqServer === '') {
            reqError = i18n.t('user.lab.error_server');
            return;
        }
        if (packageList.length === 0) {
            reqError = i18n.t('user.lab.error_no_packages');
            return;
        }
        if (invalidPackages.length > 0) {
            reqError = i18n.t('common.error.invalid_package_name');
            return;
        }
        if (packageList.length > MAX_PACKAGES) {
            reqError = i18n.t('common.error.too_many_packages');
            return;
        }
        submitting = true;
        const response = await post('package-requests', {
            server_pk: Number(reqServer),
            action: reqAction,
            packages: packageList,
            reason: reqReason.trim(),
        });
        submitting = false;
        if (!response.ok) {
            reqError = errorText(i18n, response.data?.error, 'user.lab.request_error', response.status);
            return;
        }
        reqPackages = '';
        reqReason = '';
        reqSent = response.data?.direct ? 'direct' : 'request';
        refreshRequests();
    }

    function askCancel(request) {
        cancelTarget = request;
        cancelModal = true;
    }

    async function cancelRequest() {
        const request = cancelTarget;
        cancelModal = false;
        cancelTarget = null;
        if (!request) return;
        const response = await del(`package-requests${qs({ pk: request.pk })}`);
        if (!response.ok) {
            requestsError = errorText(i18n, response.data?.error, 'user.lab.cancel_error', response.status);
        }
        refreshRequests();
    }

    /** @param {any} request */
    function isMine(request) {
        return request.requester != null
            && (request.requester === user?.username || request.requester === user?.linux?.username);
    }

    let sortedRequests = $derived(requests ? [...requests].sort((a, b) => {
        const pa = a.status === 'pending' ? 0 : 1;
        const pb = b.status === 'pending' ? 0 : 1;
        if (pa !== pb) return pa - pb;
        return String(b.created_at ?? '').localeCompare(String(a.created_at ?? '')) || Number(b.pk) - Number(a.pk);
    }) : null);
</script>

<Modal title={i18n.t('common.confirm')} bind:open={cancelModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12" />
        <h3 class="mb-5 text-lg font-normal text-gray-500">{i18n.t('user.lab.cancel_confirm')}</h3>
        <Button color="red" onclick={cancelRequest}>{i18n.t('common.yes')}</Button>
        <Button color="alternative">{i18n.t('common.no')}</Button>
    </div>
</Modal>

<div class="grid grid-cols-1 xl:grid-cols-2 gap-4 p-4 w-full">
    <!-- labs I administer -->
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 xl:col-span-2">
        <h5 class="mb-2 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.title')}</h5>
        <p class="mb-4 text-sm">{i18n.t('user.lab.intro')}</p>
        <Table>
            <TableHead>
                <TableHeadCell>{i18n.t('user.lab.lab')}</TableHeadCell>
                <TableHeadCell>{i18n.t('user.lab.labadm_group')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#each labs as lab (lab.group_pk)}
                <TableBodyRow>
                    <TableBodyCell>{lab.group}</TableBodyCell>
                    <TableBodyCell>{#if lab.labadm_group}<code>{lab.labadm_group}</code>{:else}<span class="text-gray-400">-</span>{/if}</TableBodyCell>
                </TableBodyRow>
                {:else}
                <TableBodyRow>
                    <TableBodyCell colspan="2" class="text-center">{i18n.t('user.lab.no_labs')}</TableBodyCell>
                </TableBodyRow>
                {/each}
            </TableBody>
        </Table>
    </Card>

    <!-- nfssudo help -->
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 xl:col-span-2">
        <h5 class="mb-2 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.nfssudo_title')}</h5>
        <p class="mb-3 text-sm">{@html i18n.t('user.lab.nfssudo_intro')}</p>
        <ul class="mb-4 list-disc space-y-1 ps-5 text-sm">
            <li>{@html i18n.t('user.lab.rule_group')}</li>
            <li>{@html i18n.t('user.lab.rule_root')}</li>
            <li>{@html i18n.t('user.lab.rule_password')}</li>
            <li>{@html i18n.t('user.lab.rule_paths')}</li>
            <li>{@html i18n.t('user.lab.rule_chown')}</li>
            <li>{@html i18n.t('user.lab.rule_modes')}</li>
            <li>{@html i18n.t('user.lab.rule_symlinks')}</li>
            <li>{@html i18n.t('user.lab.rule_owner_node')}</li>
            <li>{@html i18n.t('user.lab.rule_audit')}</li>
        </ul>
        <h6 class="mb-2 text-lg font-semibold text-gray-900">{i18n.t('user.lab.examples')}</h6>
        <div class="overflow-x-auto">
            <table class="w-full text-sm text-left">
                <tbody class="divide-y divide-gray-200">
                    {#each EXAMPLES as [key, command] (key)}
                    <tr>
                        <td class="py-2 pe-4 align-top"><code class="block whitespace-nowrap rounded bg-gray-900 px-2 py-1 text-gray-100">{command}</code></td>
                        <td class="py-2 align-top">{@html i18n.t(`user.lab.ex_${key}`)}</td>
                    </tr>
                    {/each}
                </tbody>
            </table>
        </div>
        <p class="mt-3 text-sm">{@html i18n.t('user.lab.output_hint')}</p>
    </Card>

    <!-- owner-lab sudo and local scratch -->
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <h5 class="mb-2 text-xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.sudo_title')}</h5>
        <p class="mb-3 text-sm">{@html i18n.t('user.lab.sudo_text')}</p>
        <Alert color="yellow">{i18n.t('user.lab.sudo_warning')}</Alert>
        <p class="mt-3 text-sm">{@html i18n.t('user.lab.sudo_shared')}</p>
    </Card>
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <h5 class="mb-2 text-xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.scratch_title')}</h5>
        <p class="text-sm">{@html i18n.t('user.lab.scratch_text')}</p>
    </Card>

    <!-- recent activity -->
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 xl:col-span-2">
        <div class="flex flex-wrap justify-between items-center gap-3 mb-4">
            <h5 class="text-2xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.activity_title')}</h5>
            <div class="flex items-center gap-2">
                {#if labs.length > 1}
                <Select bind:value={activityLab} onchange={changeLab} class="w-48" aria-label={i18n.t('user.lab.lab')}>
                    {#each labs as lab (lab.group_pk)}
                    <option value={lab.group_pk}>{lab.group}</option>
                    {/each}
                </Select>
                {/if}
                <Button size="sm" color="alternative" onclick={refreshActivity} disabled={activityLoading || activityLab === ''}>{i18n.t('user.lab.refresh')}</Button>
            </div>
        </div>
        {#if activityError}
        {#key activityError}
        <Alert color="red" class="mb-4" dismissable>{activityError}</Alert>
        {/key}
        {/if}
        <div class="max-h-[32rem] overflow-y-auto">
            <Table>
                <TableHead>
                    <TableHeadCell width="180px">{i18n.t('user.lab.time')}</TableHeadCell>
                    <TableHeadCell width="140px">{i18n.t('user.username')}</TableHeadCell>
                    <TableHeadCell>{i18n.t('user.lab.content')}</TableHeadCell>
                </TableHead>
                <TableBody class="divide-y">
                    {#if !activity}
                    <TableBodyRow>
                        <TableBodyCell colspan="3" class="text-center">{i18n.t('user.log_loading')}</TableBodyCell>
                    </TableBodyRow>
                    {:else if activity.length === 0}
                    <TableBodyRow>
                        <TableBodyCell colspan="3" class="text-center">{i18n.t('user.lab.activity_none')}</TableBodyCell>
                    </TableBodyRow>
                    {:else}
                    {#each activity as line, i (i)}
                    <TableBodyRow>
                        <TableBodyCell class="align-top text-xs">{line.created_at ? formatDate(line.created_at) : '-'}</TableBodyCell>
                        <TableBodyCell class="align-top">{line.username ?? '-'}</TableBodyCell>
                        <TableBodyCell class="align-top whitespace-normal break-all font-mono text-xs">{line.content}</TableBodyCell>
                    </TableBodyRow>
                    {/each}
                    {/if}
                </TableBody>
            </Table>
        </div>
    </Card>

    <!-- package request form -->
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <h5 class="mb-2 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.request_title')}</h5>
        {#if packageServers.length === 0}
        <Alert color="gray">{i18n.t('user.lab.no_package_servers')}</Alert>
        {:else}
        <form class="space-y-4" onsubmit={submitRequest}>
            <div class="flex gap-3">
                <Label class="w-full space-y-2">
                    <span>{i18n.t('user.lab.server')}</span>
                    <Select bind:value={reqServer}>
                        <option value="" disabled>{i18n.t('user.lab.select_server')}</option>
                        {#each packageServers as server (server.pk)}
                        <option value={server.pk}>{server.domainname}{server.direct ? '' : ` (${i18n.t('user.lab.needs_approval')})`}</option>
                        {/each}
                    </Select>
                </Label>
                <Label class="space-y-2" style="min-width:140px">
                    <span>{i18n.t('user.lab.action')}</span>
                    <Select bind:value={reqAction}>
                        <option value="install">{i18n.t('common.package.action_install')}</option>
                        <option value="remove">{i18n.t('common.package.action_remove')}</option>
                    </Select>
                </Label>
            </div>
            <Label class="w-full space-y-2">
                <span>{i18n.t('user.lab.packages')}</span>
                <Input type="text" bind:value={reqPackages} placeholder="r-base-dev libhdf5-dev" autocomplete="off" spellcheck="false" />
            </Label>
            <p class="text-sm {invalidPackages.length > 0 || packageList.length > MAX_PACKAGES ? 'text-red-600' : 'text-gray-500'}">
                {#if invalidPackages.length > 0}
                {i18n.t('user.lab.invalid_names', { names: invalidPackages.join(', ') })}
                {:else}
                {i18n.t('user.lab.packages_hint', { max: MAX_PACKAGES })}
                {/if}
            </p>
            <Label class="w-full space-y-2">
                <span>{i18n.t('user.lab.reason')}</span>
                <Textarea rows={3} bind:value={reqReason} placeholder={i18n.t('user.lab.reason_placeholder')} />
            </Label>
            {#if reqError}
            {#key reqError}
            <Alert color="red" dismissable>{reqError}</Alert>
            {/key}
            {/if}
            {#if reqSent}
            <Alert color="green" dismissable onclose={() => reqSent = false}>{i18n.t(reqSent === 'direct' ? 'user.lab.run_sent' : 'user.lab.request_sent')}</Alert>
            {/if}
            <Button type="submit" color="blue" disabled={submitting}>{i18n.t(selectedDirect ? 'user.lab.submit_run' : 'user.lab.submit_request')}</Button>
        </form>
        {/if}
    </Card>

    <!-- requests -->
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <div class="flex justify-between items-center mb-4">
            <h5 class="text-2xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.requests_title')}</h5>
            <Button size="sm" color="alternative" onclick={refreshRequests}>{i18n.t('user.lab.refresh')}</Button>
        </div>
        {#if requestsError}
        {#key requestsError}
        <Alert color="red" class="mb-4" dismissable>{requestsError}</Alert>
        {/key}
        {/if}
        <div class="max-h-[36rem] overflow-y-auto">
            <Table>
                <TableHead>
                    <TableHeadCell>{i18n.t('user.lab.request')}</TableHeadCell>
                    <TableHeadCell>{i18n.t('user.lab.status')}</TableHeadCell>
                    <TableHeadCell width="60px"></TableHeadCell>
                </TableHead>
                <TableBody class="divide-y">
                    {#if !sortedRequests}
                    <TableBodyRow>
                        <TableBodyCell colspan="3" class="text-center">{i18n.t('user.log_loading')}</TableBodyCell>
                    </TableBodyRow>
                    {:else if sortedRequests.length === 0}
                    <TableBodyRow>
                        <TableBodyCell colspan="3" class="text-center">{i18n.t('user.lab.requests_none')}</TableBodyCell>
                    </TableBodyRow>
                    {:else}
                    {#each sortedRequests as request (request.pk)}
                    <TableBodyRow>
                        <TableBodyCell class="align-top whitespace-normal">
                            <div class="text-xs font-normal text-gray-500">{request.created_at ? formatDate(request.created_at) : '-'} · {request.server} · {request.requester ?? '-'}</div>
                            <div><span class="font-semibold">{i18n.t(`common.package.action_${request.action}`)}</span>: <code class="break-all">{(request.packages ?? []).join(' ')}</code></div>
                            {#if request.reason}
                            <div class="mt-1 text-xs font-normal text-gray-500 whitespace-pre-wrap">{request.reason}</div>
                            {/if}
                        </TableBodyCell>
                        <TableBodyCell class="align-top whitespace-normal">
                            <PackageStatus {request} />
                        </TableBodyCell>
                        <TableBodyCell class="align-top">
                            {#if request.status === 'pending' && isMine(request)}
                            <Button size="xs" color="alternative" onclick={() => askCancel(request)}>{i18n.t('user.lab.cancel_request')}</Button>
                            {/if}
                        </TableBodyCell>
                    </TableBodyRow>
                    {/each}
                    {/if}
                </TableBody>
            </Table>
        </div>
    </Card>
</div>
