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
        Select,
        Textarea,
    } from '#lib/components/ui/index.js';
    import PackageStatus from '#lib/components/PackageStatus.svelte';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { formatDate } from '#lib/utils.js';

    import { onMount, onDestroy } from 'svelte';

    const i18n = get();

    const STATUSES = ['pending', 'approved', 'rejected', 'done', 'failed'];

    let requests = $state(null);
    let statusFilter = $state('');
    /** @type {string | null} */
    let listError = $state(null);
    let refreshInterval;

    let decideModal = $state(false);
    let decideTarget = $state(null);
    let decideApprove = $state(true);
    let decideNote = $state('');
    let deciding = $state(false);
    /** @type {string | null} */
    let decideError = $state(null);

    onMount(() => {
        refreshRequests();
        // approved requests turn into done / failed once the node has run them
        refreshInterval = setInterval(refreshRequests, 10000);
    });

    onDestroy(() => {
        if (refreshInterval) clearInterval(refreshInterval);
    });

    async function refreshRequests() {
        const response = await apiGet(`package-requests${qs({ status: statusFilter })}`);
        if (response.ok) {
            requests = response.data;
            listError = null;
        } else {
            requests = requests ?? [];
            listError = errorText(i18n, response.data?.error, 'admin.packages.load_failed', response.status);
        }
    }

    /** @param {Event & { currentTarget: HTMLSelectElement }} event */
    function changeFilter(event) {
        // read the new value from the event: the binding may update after this handler
        statusFilter = event.currentTarget.value;
        requests = null;
        refreshRequests();
    }

    function openDecide(request, approve) {
        decideTarget = request;
        decideApprove = approve;
        decideNote = '';
        decideError = null;
        decideModal = true;
    }

    async function decide(event) {
        event.preventDefault();
        if (!decideTarget || deciding) return;
        deciding = true;
        decideError = null;
        const response = await post('package-requests/decide', {
            pk: Number(decideTarget.pk),
            approve: decideApprove,
            note: decideNote.trim(),
        });
        deciding = false;
        if (!response.ok) {
            decideError = errorText(i18n, response.data?.error, 'admin.packages.error', response.status);
            return;
        }
        decideModal = false;
        decideTarget = null;
        refreshRequests();
    }

    // pending requests first, then the newest
    let sorted = $derived(requests ? [...requests].sort((a, b) => {
        const pa = a.status === 'pending' ? 0 : 1;
        const pb = b.status === 'pending' ? 0 : 1;
        if (pa !== pb) return pa - pb;
        return String(b.created_at ?? '').localeCompare(String(a.created_at ?? '')) || Number(b.pk) - Number(a.pk);
    }) : null);
    let pendingCount = $derived(requests ? requests.filter(r => r.status === 'pending').length : 0);
</script>

<Modal bind:open={decideModal} size="sm" autoclose={false} class="w-full">
    <form id="decide-form" class="space-y-4" onsubmit={decide}>
        <h3 class="mb-4 text-xl font-medium text-gray-900 dark:text-white">{i18n.t(decideApprove ? 'admin.packages.approve_title' : 'admin.packages.reject_title')}</h3>
        {#if decideTarget}
        <dl class="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
            <dt class="font-medium text-gray-900">{i18n.t('admin.packages.server')}</dt>
            <dd>{decideTarget.server}</dd>
            <dt class="font-medium text-gray-900">{i18n.t('admin.packages.action')}</dt>
            <dd>{i18n.t(`common.package.action_${decideTarget.action}`)}</dd>
            <dt class="font-medium text-gray-900">{i18n.t('admin.packages.packages')}</dt>
            <dd><code class="break-all">{(decideTarget.packages ?? []).join(' ')}</code></dd>
            <dt class="font-medium text-gray-900">{i18n.t('admin.packages.requester')}</dt>
            <dd>{decideTarget.requester ?? '-'}</dd>
            {#if decideTarget.reason}
            <dt class="font-medium text-gray-900">{i18n.t('admin.packages.reason')}</dt>
            <dd class="whitespace-pre-wrap">{decideTarget.reason}</dd>
            {/if}
        </dl>
        {/if}
        {#if decideApprove}
        <Alert color="yellow">{i18n.t('admin.packages.approve_hint')}</Alert>
        {/if}
        <Label class="w-full space-y-2">
            <span>{i18n.t('admin.packages.note')}</span>
            <Textarea rows={3} bind:value={decideNote} placeholder={i18n.t('admin.packages.note_placeholder')} />
        </Label>
        {#if decideError}
        {#key decideError}
        <Alert color="red" dismissable>{decideError}</Alert>
        {/key}
        {/if}
    </form>
    {#snippet footer()}
        <Button color={decideApprove ? 'green' : 'red'} type="submit" form="decide-form" disabled={deciding}>{i18n.t(decideApprove ? 'admin.packages.approve' : 'admin.packages.reject')}</Button>
        <Button color="alternative" onclick={() => decideModal = false}>{i18n.t('common.cancel')}</Button>
    {/snippet}
</Modal>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <div class="flex flex-wrap justify-between items-center gap-3 mb-2">
            <h5 class="text-2xl font-bold tracking-tight text-gray-900 dark:text-white">
                {i18n.t('admin.packages.title')}
                {#if pendingCount > 0}
                <span class="ms-2 rounded-full bg-yellow-100 px-2.5 py-0.5 text-sm font-semibold text-yellow-800 align-middle">{i18n.t('admin.packages.pending_count', { count: pendingCount })}</span>
                {/if}
            </h5>
            <Label class="flex items-center gap-2">
                <span class="whitespace-nowrap">{i18n.t('admin.packages.filter')}</span>
                <Select bind:value={statusFilter} onchange={changeFilter} class="w-40">
                    <option value="">{i18n.t('common.all')}</option>
                    {#each STATUSES as status}
                    <option value={status}>{i18n.t(`common.package.status_${status}`)}</option>
                    {/each}
                </Select>
            </Label>
        </div>
        <p class="mb-5 text-sm text-gray-500">{i18n.t('admin.packages.description')}</p>
        {#if listError}
        {#key listError}
        <Alert color="red" class="mb-4" dismissable>{listError}</Alert>
        {/key}
        {/if}
        <Table>
            <TableHead>
                <TableHeadCell>{i18n.t('admin.packages.created')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.packages.server')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.packages.requester')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.packages.request')}</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.packages.status')}</TableHeadCell>
                <TableHeadCell width="180px" class="text-center">{i18n.t('common.actions')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !sorted}
                <TableBodyRow>
                    <TableBodyCell colspan="6" class="text-center">{i18n.t('admin.packages.loading')}</TableBodyCell>
                </TableBodyRow>
                {:else if sorted.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="6" class="text-center">{i18n.t('admin.packages.none')}</TableBodyCell>
                </TableBodyRow>
                {:else}
                {#each sorted as request (request.pk)}
                <TableBodyRow class={request.status === 'pending' ? 'bg-yellow-50' : ''}>
                    <TableBodyCell class="align-top text-xs">{request.created_at ? formatDate(request.created_at) : '-'}</TableBodyCell>
                    <TableBodyCell class="align-top">{request.server}</TableBodyCell>
                    <TableBodyCell class="align-top">{request.requester ?? '-'}</TableBodyCell>
                    <TableBodyCell class="align-top whitespace-normal min-w-64">
                        <div><span class="font-semibold">{i18n.t(`common.package.action_${request.action}`)}</span>: <code class="break-all">{(request.packages ?? []).join(' ')}</code></div>
                        {#if request.reason}
                        <div class="mt-1 text-xs font-normal text-gray-500 whitespace-pre-wrap">{request.reason}</div>
                        {/if}
                    </TableBodyCell>
                    <TableBodyCell class="align-top whitespace-normal min-w-48">
                        <PackageStatus {request} />
                    </TableBodyCell>
                    <TableBodyCell class="align-top text-center">
                        {#if request.status === 'pending'}
                        <div class="flex gap-1 justify-center">
                            <Button size="xs" color="green" onclick={() => openDecide(request, true)}>{i18n.t('admin.packages.approve')}</Button>
                            <Button size="xs" color="red" onclick={() => openDecide(request, false)}>{i18n.t('admin.packages.reject')}</Button>
                        </div>
                        {:else}
                        <span class="text-gray-400">-</span>
                        {/if}
                    </TableBodyCell>
                </TableBodyRow>
                {/each}
                {/if}
            </TableBody>
        </Table>
    </Card>
</div>
