<script>
    import MultiSelect from './MultiSelect.svelte';
    import { get } from '#lib/translations.js';

    /** @type {{ users?: { username: string, name: string }[], selected?: string[] }} */
    let { users = [], selected = $bindable([]) } = $props();

    const i18n = get();

    // searchable by Linux user name and display name
    let items = $derived(users.map(u => ({ name: u.name ? `${u.username} (${u.name})` : u.username, value: u.username })));
</script>

<MultiSelect
    {items}
    bind:selected
    labelKey="name"
    valueKey="value"
    placeholder={i18n.t('common.search_user')}
    emptyText={i18n.t('common.no_users')}
/>
