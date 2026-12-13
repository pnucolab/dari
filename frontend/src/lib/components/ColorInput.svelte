<script>
    /*
        Color picker with its #rrggbb value as text (copy / paste). `value` is bindable; the text
        is applied once it is a valid color.
    */
    import { cx } from '#lib/components/ui/cx.js';

    /** @type {{ value: string, name?: string, label?: string, class?: string }} */
    let { value = $bindable(), name = undefined, label = undefined, class: className = '' } = $props();

    let text = $state('');
    $effect.pre(() => {
        text = value;
    });

    /** @param {string} t */
    function setText(t) {
        text = t.trim();
        const v = text.startsWith('#') ? text : `#${text}`;
        if (/^#[0-9a-fA-F]{6}$/.test(v)) value = v.toLowerCase();
    }
</script>

<div class={cx('flex items-center gap-1', className)}>
    <input type="color" bind:value class="h-9 w-12 shrink-0 cursor-pointer rounded border border-gray-300" aria-label={label} />
    <input type="text" value={text} oninput={(e) => setText(e.currentTarget.value)} onblur={() => (text = value)}
        maxlength="7" spellcheck="false" aria-label={label}
        class="w-24 rounded-lg border border-gray-300 bg-gray-50 px-2 py-2 font-mono text-sm text-gray-900 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500" />
    {#if name}<input type="hidden" {name} {value} />{/if}
</div>
