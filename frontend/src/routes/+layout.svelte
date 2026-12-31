<script>
    import { barGradient, applyTheme } from '#lib/utils.js';
    import "../app.css";

    import { page } from '$app/state';
    import { goto } from '$app/navigation';
    import { use } from '#lib/translations.js';
    import { post, isAdminPath, ADMIN_LOGIN } from '#lib/api.js';
    import Dropdown from '#lib/components/ui/Dropdown.svelte';
    import DropdownItem from '#lib/components/ui/DropdownItem.svelte';
    import Icon from '#lib/components/ui/Icon.svelte';
    import { drawerHidden } from '#lib/store.js';
    import { sectionOf, visibleSections, visibleItems } from '#lib/adminMenu.js';

    /** @type {{ data: import('./$types').LayoutData, children: import('svelte').Snippet }} */
    let { data, children } = $props();

    const i18n = use(() => data);

    let user = $derived(data.user);
    // the admin panel (admin origin, own session): logo and account menu belong to it
    let adminArea = $derived(isAdminPath(page.url.pathname));
    let admin = $derived(adminArea ? data.admin : null);
    let adminSections = $derived(admin ? visibleSections(admin) : []);
    let adminSection = $derived(admin ? (sectionOf(page.url.pathname) ?? adminSections[0] ?? null) : null);

    async function adminLogout() {
        await post('admin/logout');
        await goto(ADMIN_LOGIN, { replaceState: true, invalidateAll: true });
    }

    const handleChange = (lang) => {
        i18n.setLocale(lang);
        document.cookie = `lang=${lang}; path=/; max-age=31536000; SameSite=Lax`;
        langDropdownOpen = false;
    };

    // the <html lang> follows the language menu (the page is static, nothing renders it server-side)
    $effect(() => {
        if (i18n.locale) document.documentElement.lang = i18n.locale;
    });

    let langDropdownOpen = $state(false);
    let brand = $derived(data.brand);
    $effect(() => applyTheme(brand?.theme_primary, brand?.theme_secondary));
    let sitename = $derived(i18n.locale === 'en' && brand?.sitename_en ? brand.sitename_en : brand?.sitename);
</script>

<svelte:head>
    {#if brand?.favicon}
        <link rel="icon" href="/api/favicon.ico?v={brand.favicon}" sizes="48x48" />
        <link rel="icon" type="image/png" href="/api/favicon.png?v={brand.favicon}" sizes="192x192" />
        <link rel="apple-touch-icon" href="/api/apple-touch-icon.png?v={brand.favicon}" />
    {:else}
        <link rel="icon" href="/favicon.ico" />
    {/if}
    {#if brand && brand.sitename}
        <title>{sitename} IT Service Portal</title> 
    {/if}
</svelte:head>

{#if brand && brand.sitename}
    <!--
        Fixed height (h-16, the border included): the sidebar and the page area of
        the layouts below start at top-16, exactly at the navbar's bottom edge.
    -->
    <nav class="sticky top-0 z-30 flex h-16 w-full items-center justify-between border-b border-slate-300 px-2 pt-2 sm:px-4">
        <div class="fixed top-0 start-0 end-0 h-2" style="background: {barGradient(brand.bar)};"></div>
        <div class="flex items-center">
            <button
                type="button"
                class="ms-1 me-1 rounded-lg p-1.5 hover:bg-gray-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-gray-400 md:hidden"
                aria-label={i18n.t('common.menu')}
                onclick={() => drawerHidden.set(false)}
            >
                <Icon name="menu" class="w-6 h-6" />
            </button>
            <a href={adminArea ? '/admin' : '/'} class="flex items-center gap-3 ps-1">
                {#if brand.logo}
                <img src={brand.logo} alt="{sitename} IT Service Portal" class="w-10 h-10" />
                {/if}
                <div class="self-center whitespace-nowrap font-semibold pt-2"><span class="absolute text-xs top-4">{sitename}</span>IT Service Portal</div>
            </a>
            {#if adminArea}
            <span class="ms-3 mt-2 rounded-sm bg-red-100 px-2 py-0.5 text-xs font-medium text-red-800">{i18n.t('common.admin_badge')}</span>
            {/if}
            {#if admin}
            <div class="ms-6 mt-2 hidden md:flex items-center gap-1">
                {#each adminSections as s (s.key)}
                <a href={visibleItems(admin, s)[0].href + '/'}
                    class="rounded-md px-3 py-1.5 text-sm font-medium {adminSection?.key === s.key ? 'bg-gray-100 text-gray-900' : 'text-gray-500 hover:bg-gray-50 hover:text-gray-900'}">{i18n.t(s.label)}</a>
                {/each}
            </div>
            {/if}
        </div>
        <div class="flex items-center gap-4 pe-3">
            <Dropdown bind:open={langDropdownOpen} label={i18n.t('common.language')} triggerClass="lang-menu rounded-lg text-gray-500 hover:text-gray-700">
                {#snippet trigger()}<Icon name="language" class="w-7 h-7" />{/snippet}
                {#each i18n.locales as value}
                <DropdownItem onclick={() => handleChange(value)}>{i18n.t(`common.${value}`)}</DropdownItem>
                {/each}
            </Dropdown>
            {#if admin}
            <Dropdown label={i18n.t('common.account_menu')} triggerClass="rounded-full">
                {#snippet trigger()}
                    <span class="flex h-8 w-8 items-center justify-center rounded-full bg-red-50 p-1 text-red-700 ring-2 ring-red-300">
                        <Icon name="avatar" class="h-full w-full rounded-full" />
                    </span>
                {/snippet}
                <li role="none" class="px-4 py-2 text-sm text-gray-500 whitespace-nowrap">{admin.name || admin.username} ({admin.username})</li>
                <DropdownItem onclick={adminLogout}>
                    <span class="ms-2">{i18n.t('common.logout')}</span>
                </DropdownItem>
            </Dropdown>
            {:else if user && !adminArea}
            <Dropdown label={i18n.t('common.account_menu')} triggerClass="rounded-full">
                {#snippet trigger()}
                    <span class="flex h-8 w-8 items-center justify-center rounded-full bg-gray-100 p-1 text-gray-600 ring-2 ring-gray-300">
                        <Icon name="avatar" class="h-full w-full rounded-full" />
                    </span>
                {/snippet}
                <DropdownItem href="/profile/">
                    <span class="ms-2">{i18n.t('common.profile')}</span>
                </DropdownItem>
                <DropdownItem href="/logout/">
                    <span class="ms-2">{i18n.t('common.logout')}</span>
                </DropdownItem>
            </Dropdown>
            {/if}
        </div>
    </nav>

    <div class="lg:flex w-full">
        {@render children()}
        <footer class="fixed bottom-0 start-0 w-full bg-white border-t border-slate-300">
            <div class="flex justify-end items-center h-14 px-10">
                <span class="text-xs md:text-sm text-gray-500"><a href="/privacy">{i18n.t('common.privacy')}</a></span>
            </div>
        </footer>
    </div>
{:else}
    {@render children()}
{/if}

