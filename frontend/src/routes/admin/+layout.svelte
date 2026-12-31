<script>
    import "../../app.css";

    import { page } from '$app/state';
    import { get } from '#lib/translations.js';
    import { ADMIN_LOGIN } from '#lib/api.js';
    import { sectionOf, visibleSections, visibleItems } from '#lib/adminMenu.js';
    import Sidebar from '#lib/components/ui/Sidebar.svelte';
    import SidebarItem from '#lib/components/ui/SidebarItem.svelte';

    /** @type {{ data: import('./$types').LayoutData, children: import('svelte').Snippet }} */
    let { data, children } = $props();

    const i18n = get();

    // the login page (no admin session yet) has no sidebar
    let loginPage = $derived(page.url.pathname.replace(/\/+$/, '') === ADMIN_LOGIN);

    let sections = $derived(visibleSections(data.admin));
    let current = $derived(sectionOf(page.url.pathname) ?? sections[0] ?? null);

</script>

{#if loginPage}
{@render children()}
{:else}

<Sidebar>
    <!-- small screens: the navbar's section menu is hidden, the drawer carries it -->
    <ul class="space-y-1 md:hidden">
        {#each sections as s (s.key)}
        <li>
            <a href={visibleItems(data.admin, s)[0].href + '/'}
                class="block rounded-sm px-2 py-1.5 text-sm font-semibold {current?.key === s.key ? 'bg-gray-100 text-gray-900' : 'text-gray-500 hover:bg-gray-100'}">{i18n.t(s.label)}</a>
        </li>
        {/each}
    </ul>
    <hr class="my-2 border-gray-200 md:hidden" />
    {#if current}
    <ul class="space-y-2">
        {#each visibleItems(data.admin, current) as item (item.href)}
        <SidebarItem href={item.href} icon={item.icon} label={i18n.t(item.label)} />
        {/each}
    </ul>
    {/if}
</Sidebar>

<main class="fixed start-0 md:start-64 top-16 bottom-14 right-0 overflow-y-auto">
    {@render children()}
</main>
{/if}
