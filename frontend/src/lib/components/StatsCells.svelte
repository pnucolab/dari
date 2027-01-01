<script>
    import TableBodyCell from '#lib/components/ui/TableBodyCell.svelte';
    import Icon from '#lib/components/ui/Icon.svelte';
    import Meter from '#lib/components/Meter.svelte';
    import { get } from '#lib/translations.js';

    /** @type {{ stats: any, onwake?: (() => void) | null }} */
    let { stats, onwake = null } = $props();

    const i18n = get();

    /** @param {number | null | undefined} b */
    function gb(b) {
        if (b == null) return '-';
        const g = b / 1024 ** 3;
        return g >= 100 ? g.toFixed(0) : g.toFixed(1);
    }
    /** @param {any} g */
    function memPct(g) {
        return g.mem_total ? (g.mem_used / g.mem_total) * 100 : null;
    }
    let gpus = $derived(stats?.gpus ?? []);
</script>

{#if stats}
<TableBodyCell class="px-3"><Meter value={stats.temp} label={`${Math.round(stats.temp ?? 0)}°C`} warn={70} danger={85} /></TableBodyCell>
<TableBodyCell class="px-3"><Meter value={stats.cpu} label={`${Math.round(stats.cpu ?? 0)}%`} /></TableBodyCell>
<TableBodyCell class="px-3">
    <Meter value={stats.mem_total ? stats.mem_used : null} max={stats.mem_total} label={`${gb(stats.mem_used)} / ${gb(stats.mem_total)} GB`} warn={80} danger={95} />
</TableBodyCell>
<TableBodyCell class="px-3">
    {#if gpus.length}
    <div class="flex flex-col gap-2">
        {#each gpus as g, i}
        <div class="flex flex-col gap-0.5 {i > 0 ? 'border-t border-gray-100 pt-2 dark:border-gray-700' : ''}" title={g.name}>
            <Meter value={g.util} label={`${Math.round(g.util ?? 0)}%`} title={g.name} />
            <Meter value={memPct(g)} label={`${gb(g.mem_used)} / ${gb(g.mem_total)} GB`} title={g.name} warn={80} danger={95} />
            <Meter value={g.temp} label={`${Math.round(g.temp ?? 0)}°C`} title={g.name} warn={70} danger={85} />
        </div>
        {/each}
    </div>
    {:else}
    <span class="text-gray-400">-</span>
    {/if}
</TableBodyCell>
{:else}
<TableBodyCell colspan="4" class="text-center">
    <span>{i18n.t('admin.servers.no_info')}</span>
    {#if onwake}
    <button type="button" class="ml-2 inline-flex items-center rounded p-1 align-middle text-gray-500 hover:bg-gray-100 hover:text-emerald-600 dark:hover:bg-gray-700" title={i18n.t('admin.servers.wake')} aria-label={i18n.t('admin.servers.wake')} onclick={onwake}><Icon name="power" class="h-4 w-4" /></button>
    {/if}
</TableBodyCell>
{/if}
