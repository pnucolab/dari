<script>
    import "../../app.css";

    import { get } from '#lib/translations.js';
    import Sidebar from '#lib/components/ui/Sidebar.svelte';
    import SidebarItem from '#lib/components/ui/SidebarItem.svelte';

    /** @type {{ data: import('./$types').LayoutData, children: import('svelte').Snippet }} */
    let { data, children } = $props();

    const i18n = get();

    let user = $derived(data.user);
</script>

<Sidebar>
    <ul class="space-y-2">
        <SidebarItem href="/" icon="chart-pie" label={i18n.t('user.dashboard')} />
        <SidebarItem href="/otp" icon="lock" label={i18n.t('user.otp.title')} />
        <SidebarItem href="/vpn" icon="globe" label={i18n.t('user.vpn')} />
        {#if user.linux || !user.is_guest}
            <!-- guests (no Linux account) use the VPN and SSO only -->
            <SidebarItem href="/linux" icon="terminal" label={i18n.t('user.linux')} />
        {/if}
        <!-- management (admins, group and lab admins) is on the admin site: no entry point here -->
    </ul>
</Sidebar>
<main class="fixed start-0 md:start-64 top-16 bottom-14 right-0 overflow-y-auto">
    {@render children()}
</main>
