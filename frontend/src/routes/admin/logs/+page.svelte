<script>
    /*
        Access log review (접속기록): every service's log lines (portal, SSO, VPN, admin panel,
        lab admins, ...) with filters, cursor paging ("more") and a CSV export of the same filter
        for the periodic review.
    */
    import {
        Card,
        Table,
        TableHead,
        TableHeadCell,
        TableBody,
        TableBodyRow,
        TableBodyCell,
        Label,
        Input,
        Select,
        Checkbox,
        Button,
        Alert,
    } from '#lib/components/ui/index.js';
    import { onMount } from 'svelte';
    import { formatDate } from '#lib/utils.js';
    import { get } from '#lib/translations.js';
    import { get as apiGet, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';

    const i18n = get();

    const SERVICES = ['Portal', 'SSO', 'VPN', 'Linux', 'Admin', 'LabAdmin', 'Email'];

    // the filter being edited and the one the shown list belongs to
    let from = $state('');
    let to = $state('');
    let service = $state('');
    let q = $state('');
    let failures = $state(false);
    /** @type {Record<string, string>} */
    let applied = $state({});

    /** @type {any[] | null} */
    let items = $state(null);
    /** @type {string | null} cursor of the next page */
    let next = $state(null);
    let loading = $state(false);
    /** @type {string | null} */
    let error = $state(null);

    function currentFilter() {
        return {
            from,
            to,
            service,
            q: q.trim(),
            failures: failures ? '1' : '',
        };
    }

    /** @param {boolean} more append the next page instead of starting over */
    async function load(more = false) {
        loading = true;
        error = null;
        const response = await apiGet(`admin/access-logs${qs({ ...applied, cursor: more ? next : '' })}`);
        loading = false;
        if (!response.ok || !Array.isArray(response.data?.items)) {
            items = more ? items : [];
            error = errorText(i18n, response.data?.error, 'admin.logs.load_failed', response.status);
            return;
        }
        items = more && items ? [...items, ...response.data.items] : response.data.items;
        next = response.data.next || null;
    }

    /** @param {SubmitEvent} [event] */
    function search(event) {
        event?.preventDefault();
        applied = currentFilter();
        next = null;
        load(false);
    }

    function resetFilter() {
        from = '';
        to = '';
        service = '';
        q = '';
        failures = false;
        search();
    }

    // CSV of the applied filter (a plain download: GET with the admin session cookie)
    let csvHref = $derived(`/api/admin/access-logs${qs({ ...applied, format: 'csv' })}`);

    onMount(() => search());
</script>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <div class="flex flex-wrap justify-between items-center gap-2 mb-4">
            <h5 class="text-2xl font-bold tracking-tight text-gray-900">{i18n.t('admin.logs.title')}</h5>
            <a href={csvHref} download data-sveltekit-reload
                class="inline-flex items-center rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm font-medium text-gray-900 hover:bg-gray-100">
                {i18n.t('admin.logs.csv')}
            </a>
        </div>
        <p class="mb-4 text-sm">{i18n.t('admin.logs.description')}</p>

        <form class="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6 items-end" onsubmit={search}>
            <Label class="space-y-1">
                <span>{i18n.t('admin.logs.from')}</span>
                <Input type="date" bind:value={from} />
            </Label>
            <Label class="space-y-1">
                <span>{i18n.t('admin.logs.to')}</span>
                <Input type="date" bind:value={to} />
            </Label>
            <Label class="space-y-1">
                <span>{i18n.t('admin.logs.service')}</span>
                <Select bind:value={service}>
                    <option value="">{i18n.t('common.all')}</option>
                    {#each SERVICES as name}
                    <option value={name}>{name}</option>
                    {/each}
                </Select>
            </Label>
            <Label class="space-y-1 lg:col-span-2">
                <span>{i18n.t('admin.logs.query')}</span>
                <Input type="search" bind:value={q} placeholder={i18n.t('admin.logs.query_placeholder')} />
            </Label>
            <label class="flex items-center text-sm text-gray-700 pb-2.5">
                <Checkbox bind:checked={failures} />
                {i18n.t('admin.logs.failures_only')}
            </label>
            <div class="flex gap-2 sm:col-span-2 lg:col-span-6">
                <Button type="submit" color="blue" size="sm" disabled={loading}>{i18n.t('admin.logs.search')}</Button>
                <Button color="alternative" size="sm" onclick={resetFilter} disabled={loading}>{i18n.t('admin.logs.reset')}</Button>
            </div>
        </form>

        {#if error}
        {#key error}
        <Alert color="red" class="mb-4" dismissable>{error}</Alert>
        {/key}
        {/if}

        <Table>
            <TableHead>
                <TableHeadCell width="170px" class="text-center">{i18n.t('admin.logs.time')}</TableHeadCell>
                <TableHeadCell width="110px" class="text-center">{i18n.t('admin.logs.service')}</TableHeadCell>
                <TableHeadCell width="160px" class="text-center">{i18n.t('admin.logs.actor')}</TableHeadCell>
                <TableHeadCell width="140px" class="text-center">IP</TableHeadCell>
                <TableHeadCell>{i18n.t('admin.logs.content')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#if !items}
                <TableBodyRow>
                    <TableBodyCell colspan="5" class="text-center">{i18n.t('admin.logs.loading')}</TableBodyCell>
                </TableBodyRow>
                {:else if items.length === 0}
                <TableBodyRow>
                    <TableBodyCell colspan="5" class="text-center">{i18n.t('admin.logs.none')}</TableBodyCell>
                </TableBodyRow>
                {:else}
                {#each items as log}
                <TableBodyRow class={log.failure ? 'bg-red-50' : ''}>
                    <TableBodyCell class="text-center text-xs whitespace-nowrap">{log.created_at ? formatDate(log.created_at) : '-'}</TableBodyCell>
                    <TableBodyCell class="text-center">{log.service}</TableBodyCell>
                    <TableBodyCell class="text-center break-all">{log.actor || '-'}</TableBodyCell>
                    <TableBodyCell class="text-center text-xs break-all">{log.ip || '-'}</TableBodyCell>
                    <TableBodyCell class="break-all {log.failure ? 'text-red-700' : ''}">{log.content}</TableBodyCell>
                </TableBodyRow>
                {/each}
                {/if}
            </TableBody>
        </Table>
        {#if next}
        <div class="flex justify-center mt-4">
            <Button color="alternative" size="sm" onclick={() => load(true)} disabled={loading}>{i18n.t('admin.logs.more')}</Button>
        </div>
        {/if}
    </Card>
</div>
