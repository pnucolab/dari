<script>
    import "../../app.css";

    import { page } from '$app/state';
    import { goto } from '$app/navigation';
    import { get } from '#lib/translations.js';
    import { post, ADMIN_LOGIN } from '#lib/api.js';
    import Sidebar from '#lib/components/ui/Sidebar.svelte';
    import SidebarItem from '#lib/components/ui/SidebarItem.svelte';
    import Icon from '#lib/components/ui/Icon.svelte';

    /** @type {{ data: import('./$types').LayoutData, children: import('svelte').Snippet }} */
    let { data, children } = $props();

    // system settings and e-mail: superusers only (the server answers 403 to others)
    let superuser = $derived(data.admin?.is_superuser === true);

    const i18n = get();

    // the login page (no admin session yet) has no sidebar
    let loginPage = $derived(page.url.pathname.replace(/\/+$/, '') === ADMIN_LOGIN);

    async function logout() {
        await post('admin/logout');
        await goto(ADMIN_LOGIN, { replaceState: true, invalidateAll: true });
    }
</script>

{#if loginPage}
{@render children()}
{:else}

<Sidebar>
    <ul class="space-y-2">
        <SidebarItem href="/admin/logs" icon="clipboard-list" label={i18n.t('admin.menu.logs')} />
    </ul>
    <hr class="my-2 border-gray-200" />
    <ul class="space-y-2">
        <SidebarItem href="/admin/users" icon="user" label={i18n.t('admin.menu.users')} />
        <SidebarItem href="/admin/groups" icon="users-group" label={i18n.t('common.group_manage')} />
        <SidebarItem href="/admin/sites" icon="building" label={i18n.t('admin.menu.sites')} />
        <SidebarItem href="/admin/servers" icon="server" label={i18n.t('admin.menu.servers')} />
        <SidebarItem href="/admin/enroll" icon="server" label={i18n.t('admin.menu.enroll')} />
        <SidebarItem href="/admin/nfsshares" icon="folder" label={i18n.t('admin.menu.nfsshares')} />
        <SidebarItem href="/admin/packages" icon="archive" label={i18n.t('admin.menu.packages')} />
        <SidebarItem href="/admin/oauth" icon="key" label={i18n.t('admin.menu.oauth')} />
    </ul>
    <hr class="my-2 border-gray-200" />
    <ul class="space-y-2">
        <SidebarItem href="/admin/accounts" icon="avatar" label={i18n.t('admin.menu.accounts')} />
        {#if superuser}
        <SidebarItem href="/admin/settings" icon="adjustments-horizontal" label={i18n.t('admin.menu.settings')} />
        <SidebarItem href="/admin/email" icon="envelope" label={i18n.t('admin.menu.email')} />
        {/if}
    </ul>
    <hr class="my-2 border-gray-200" />
    <ul class="space-y-2">
        <!-- the admin origin serves only the admin panel: no way back to the portal here -->
        <li>
            <button type="button" onclick={logout}
                class="group flex w-full items-center rounded-sm p-2 text-base font-normal text-gray-900 hover:bg-gray-100">
                <Icon name="arrow-left" class="w-6 h-6 text-gray-500 transition duration-75 group-hover:text-gray-900" />
                <span class="ms-3">{i18n.t('common.logout')}</span>
            </button>
        </li>
    </ul>
</Sidebar>

<main class="fixed start-0 md:start-64 top-16 bottom-14 right-0 overflow-y-auto">
    {@render children()}
</main>
{/if}
