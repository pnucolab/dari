<script>
    /** @type {{ value: number | null | undefined, max?: number, label: string, warn?: number, danger?: number, title?: string }} */
    let { value, max = 100, label, warn = 70, danger = 90, title = '' } = $props();

    let pct = $derived(value == null || !max ? 0 : Math.max(0, Math.min(100, (value / max) * 100)));
    let color = $derived(pct >= danger ? 'bg-red-500' : pct >= warn ? 'bg-amber-400' : 'bg-emerald-500');
</script>

<div class="relative h-4 w-24 overflow-hidden rounded bg-gray-200 dark:bg-gray-700" {title}>
    {#if value != null}
    <div class="absolute inset-y-0 left-0 {color} transition-[width] duration-700 ease-out" style="width: {pct}%"></div>
    {/if}
    <div class="relative z-10 flex h-full items-center justify-center text-[10px] font-semibold leading-none text-gray-800 dark:text-gray-100 tabular-nums">{value == null ? '-' : label}</div>
</div>
