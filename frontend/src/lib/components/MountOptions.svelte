<script>
    import { Select, Input, Label } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';
    import { MOUNT_PRESETS, presetOf } from '#lib/mountPresets.js';

    /** @type {{ value: string, id?: string }} */
    let { value = $bindable(''), id = 'mount-options' } = $props();

    const i18n = get();

    let preset = $derived(presetOf(value));
    let advanced = $state(false);
    $effect(() => { if (presetOf(value) === 'custom') advanced = true; });

    function choose(event) {
        const key = event.currentTarget.value;
        if (key === 'default') value = '';
        else if (key === 'custom') advanced = true;
        else value = MOUNT_PRESETS.find(p => p.key === key)?.options ?? '';
    }
</script>

<div class="space-y-2">
    <Label class="space-y-2">
        <span>{i18n.t('admin.nfs.mount_preset')}</span>
        <Select {id} value={preset} onchange={choose}>
            <option value="default">{i18n.t('admin.nfs.preset_default')}</option>
            <option value="large">{i18n.t('admin.nfs.preset_large')}</option>
            <option value="small">{i18n.t('admin.nfs.preset_small')}</option>
            {#if advanced}<option value="custom">{i18n.t('admin.nfs.preset_custom')}</option>{/if}
        </Select>
    </Label>
    <label class="flex items-center gap-2 text-sm">
        <input type="checkbox" bind:checked={advanced} class="rounded" />
        <span>{i18n.t('admin.nfs.advanced')}</span>
    </label>
    {#if advanced}
    <Label class="space-y-2">
        <span>{i18n.t('admin.nfs.mount_options')}</span>
        <Input type="text" bind:value placeholder="rw,hard,timeo=600,retrans=2" autocomplete="off" class="font-mono text-sm" />
    </Label>
    {/if}
</div>
