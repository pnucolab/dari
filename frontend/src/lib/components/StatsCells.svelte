<script>
    import TableBodyCell from '#lib/components/ui/TableBodyCell.svelte';
    import { get } from '#lib/translations.js';

    /** @type {{ stats: any }} */
    let { stats } = $props();

    const i18n = get();

    /** @param {number | null | undefined} b */
    function gb(b) {
        return b == null ? '-' : (b / 1024 ** 3).toFixed(b >= 100 * 1024 ** 3 ? 0 : 1);
    }
    /** @param {number | null | undefined} v @param {string} unit */
    function fmt(v, unit) {
        return v == null ? '-' : `${Math.round(v)}${unit}`;
    }
    let gpus = $derived(stats?.gpus ?? []);
</script>

{#if stats}
<TableBodyCell>{fmt(stats.temp, '°C')}</TableBodyCell>
<TableBodyCell>{fmt(stats.cpu, '%')}</TableBodyCell>
<TableBodyCell>{gb(stats.mem_used)} / {gb(stats.mem_total)} GB</TableBodyCell>
<TableBodyCell class="whitespace-nowrap text-left">
    {#each gpus as g}
    <div class="text-xs" title={g.name}>
        <span class="font-medium">{fmt(g.util, '%')}</span>
        · {gb(g.mem_used)} / {gb(g.mem_total)} GB{#if g.temp != null} · {fmt(g.temp, '°C')}{/if}
    </div>
    {:else}
    <span class="text-gray-400">-</span>
    {/each}
</TableBodyCell>
{:else}
<TableBodyCell colspan="4" class="text-center">{i18n.t('admin.servers.no_info')}</TableBodyCell>
{/if}
