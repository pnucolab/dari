<script>
    /*
        Top bar editor: number of colors (1..BAR_MAX), color and width ratio of each segment,
        preview. `bar` is bindable ([{ color, width }]); a hidden input `name` carries
        `#rrggbb:width,...` for the form.
    */
    import { get } from '#lib/translations.js';
    import { barGradient, BAR_MAX } from '#lib/utils.js';
    import Input from '#lib/components/ui/Input.svelte';
    import Label from '#lib/components/ui/Label.svelte';
    import ColorInput from '#lib/components/ColorInput.svelte';

    /** @type {{ bar: { color: string, width: number }[], name?: string, primary?: string, secondary?: string }} */
    let { bar = $bindable(), name = 'bar', primary = undefined, secondary = undefined } = $props();

    const i18n = get();

    let total = $derived(bar.reduce((a, s) => a + (Number(s.width) > 0 ? Number(s.width) : 0), 0));
    let value = $derived(bar.map((s) => `${s.color}:${s.width}`).join(','));
    /** @param {number} w */
    const share = (w) => (total > 0 && Number(w) > 0 ? Math.round((Number(w) / total) * 1000) / 10 : 0);

    /** @param {number} n */
    function setCount(n) {
        n = Math.min(BAR_MAX, Math.max(1, Math.round(Number(n)) || 1));
        if (n < bar.length) bar.splice(n);
        while (bar.length < n) bar.push({ color: bar[bar.length - 1]?.color ?? '#94a3b8', width: 10 });
    }
</script>

<div class="grid gap-3">
    <div class="flex items-center gap-3">
        <Label for="bar-count" class="whitespace-nowrap">{i18n.t('common.bar_count')}</Label>
        <Input id="bar-count" type="number" min="1" max={BAR_MAX} step="1" class="w-20" value={bar.length}
            onchange={(e) => setCount(Number(e.currentTarget.value))} />
    </div>
    <div class="grid gap-2 lg:grid-cols-2">
        {#each bar as seg, i (i)}
        <div class="flex items-center gap-2">
            <span class="w-5 text-sm text-gray-500">{i + 1}</span>
            <ColorInput bind:value={seg.color} label="{i18n.t('common.bar_color')} {i + 1}" />
            {#if primary}
            <button type="button" class="h-6 w-6 shrink-0 rounded-full border border-gray-300" style="background: {primary};"
                title={i18n.t('common.theme_primary')} aria-label={i18n.t('common.theme_primary')} onclick={() => (seg.color = primary)}></button>
            {/if}
            {#if secondary}
            <button type="button" class="h-6 w-6 shrink-0 rounded-full border border-gray-300" style="background: {secondary};"
                title={i18n.t('common.theme_secondary')} aria-label={i18n.t('common.theme_secondary')} onclick={() => (seg.color = secondary)}></button>
            {/if}
            <Input type="number" min="0.1" max="1000" step="0.1" class="w-24" bind:value={seg.width}
                aria-label="{i18n.t('common.bar_width')} {i + 1}" />
            <span class="w-14 text-sm text-gray-500">{share(seg.width)}%</span>
        </div>
        {/each}
    </div>
    <input type="hidden" {name} {value} />
    <div class="h-2 w-full rounded" style="background: {barGradient(bar)};"></div>
</div>
