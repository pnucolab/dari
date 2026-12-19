<script>
    import { get } from '#lib/translations.js';
    import { onMount } from 'svelte';
    import { get as apiGet } from '#lib/api.js';
    import { formatDate } from '#lib/utils.js';
    import {
        Table,
        TableHead,
        TableHeadCell,
        TableBody,
        TableBodyRow,
        TableBodyCell,
    } from '#lib/components/ui/index.js';

    const i18n = get();

    let logs = $state(null);

    onMount(() => {
        refreshLogs();
    });

    async function refreshLogs() {
        const response = await apiGet('logs?all=true');
        if (!response.ok) {
            logs = [];
            return;
        }
        logs = response.data?.items || response.data || [];
    }
</script>

<div class="min-h-full bg-white">
    <div class="grid grid-cols-1 gap-x-10 gap-y-8 p-4 sm:p-6 lg:grid-cols-2">
        <section class="mb-0">
            <h2 class="mb-4 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('user.notice')}</h2>
            <p class="mb-8">{@html i18n.t('user.notice_detail')}</p>
            <h3 class="mb-2 text-lg font-semibold tracking-tight text-gray-900">{i18n.t('user.privacy_title')}</h3>
            <ul class="mb-0 ml-6">
                <li>{@html i18n.t('user.privacy_1')}</li>
                <li>{@html i18n.t('user.privacy_2')}</li>
                <li>{@html i18n.t('user.privacy_3')}</li>
            </ul>
        </section>

        <section class="mb-0 border-t border-gray-900/10 pt-6 lg:border-t-0 lg:pt-0">
            <h2 class="mb-4 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('user.shortcuts')}</h2>
            <h3 class="mb-2 text-lg font-semibold tracking-tight text-gray-900">{i18n.t('user.freqeuently_used')}</h3>
            <ul class="mb-8 ml-6">
                <li>{@html i18n.t('user.freqeuently_used_1')}</li>
            </ul>
            <h3 class="mb-2 text-lg font-semibold tracking-tight text-gray-900">{i18n.t('user.usage')}</h3>
            <ul class="mb-0 ml-6">
                <li>{@html i18n.t('user.usage_1')}</li>
                <li>{@html i18n.t('user.usage_2')}</li>
                <li>{@html i18n.t('user.usage_3')}</li>
            </ul>
        </section>

        <section class="mb-0 border-t border-gray-900/10 pt-6 lg:col-span-2">
            <h2 class="mb-4 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('user.service_log')}</h2>
            <Table>
                <TableHead class="border-b border-gray-900/10 bg-transparent text-gray-500">
                    <TableHeadCell width="150px" class="text-center">{i18n.t('user.service')}</TableHeadCell>
                    <TableHeadCell>{i18n.t('user.log')}</TableHeadCell>
                </TableHead>
                <TableBody>
                    {#if !logs}
                    <TableBodyRow class="border-gray-900/10 bg-transparent">
                        <TableBodyCell colspan="2" class="text-center">{i18n.t('user.log_loading')}</TableBodyCell>
                    </TableBodyRow>
                    {:else if logs.length === 0}
                    <TableBodyRow class="border-gray-900/10 bg-transparent">
                        <TableBodyCell colspan="2" class="text-center">{i18n.t('user.log_none')}</TableBodyCell>
                    </TableBodyRow>
                    {:else}
                    {#each logs as log}
                    <TableBodyRow class="border-gray-900/10 bg-transparent">
                        <TableBodyCell class="text-center">{log.service}</TableBodyCell>
                        <TableBodyCell>[{formatDate(log.created_at)}] {log.content}</TableBodyCell>
                    </TableBodyRow>
                    {/each}
                    {/if}
                </TableBody>
            </Table>
        </section>
    </div>
</div>
