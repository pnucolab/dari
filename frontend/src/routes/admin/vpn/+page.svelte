<script>
    import { page } from '$app/state';
    import { onMount } from 'svelte';
    import { Label, Select } from '#lib/components/ui/index.js';
    import VpnHosts from '#lib/components/VpnHosts.svelte';
    import { get } from '#lib/translations.js';
    import { get as apiGet } from '#lib/api.js';

    const i18n = get();
    // admins: every VPN host; group admins: their own groups' hosts
    const admin = page.data.admin?.role !== 'group';

    let groups = $state([]);
    let loaded = $state(false);
    // '' = all, '-' = shared (no owner group), otherwise a group pk
    let scope = $state('');

    onMount(async () => {
        const r = await apiGet('groups');
        if (r.ok && Array.isArray(r.data)) groups = r.data;
        loaded = true;
    });

    let scopeName = $derived(groups.find(g => String(g.pk) === scope)?.name ?? '');
    /** @param {any} h */
    function inScope(h) {
        if (scope === '') return true;
        if (scope === '-') return !h.lab_group_pk;
        return String(h.lab_group_pk) === scope || (h.allowed_groups ?? []).includes(scopeName);
    }
</script>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    {#if admin || groups.length > 1}
    <div class="flex items-center gap-2">
        <Label for="vpn-scope" class="whitespace-nowrap">{i18n.t('admin.servers.scope')}</Label>
        <Select id="vpn-scope" class="w-56" bind:value={scope}>
            <option value="">{i18n.t('common.all')}</option>
            {#if admin}<option value="-">{i18n.t('admin.vpn_hosts.shared')}</option>{/if}
            {#each groups as g (g.pk)}
            <option value={String(g.pk)}>{g.name}</option>
            {/each}
        </Select>
    </div>
    {/if}
    {#if loaded && (admin || groups.length > 0)}
    <VpnHosts {groups} {admin} filter={inScope} />
    {/if}
</div>
