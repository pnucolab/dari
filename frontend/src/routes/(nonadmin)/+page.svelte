<script>
    import { get } from '#lib/translations.js';
    import { onMount } from 'svelte';
    import { get as apiGet } from '#lib/api.js';
    import { formatDate } from '#lib/utils.js';
    import Icon from '#lib/components/ui/Icon.svelte';

    const i18n = get();

    let logs = $state(null);

    onMount(() => {
        refreshLogs();
    });

    async function refreshLogs() {
        const response = await apiGet('logs?all=true');
        if (!response.ok) {
            logs = [];
            return;
        }
        logs = response.data?.items || response.data || [];
    }
</script>

{#snippet heading(/** @type {string} */ text)}
    <h2 class="mb-3 border-b border-gray-300 pb-1.5 text-lg/6 font-bold tracking-tight text-gray-900">{text}</h2>
{/snippet}

{#snippet subheading(/** @type {string} */ text)}
    <h3 class="mb-1 text-[0.8125rem]/5 font-semibold text-gray-500">{text}</h3>
{/snippet}

<!-- The links are in the translations: the whole row is the link. -->
{#snippet links(/** @type {string[]} */ keys)}
    <ul class="m-0 list-none divide-y divide-gray-100">
        {#each keys as key (key)}
        <li class="group relative m-0 [&_a]:block [&_a]:py-1.5 [&_a]:pe-8 [&_a]:font-medium [&_a]:text-gray-800 [&_a]:no-underline [&_a:hover]:text-primary-700 [&_a:focus-visible]:text-primary-700">
            {@html i18n.t(`user.${key}`)}
            <Icon name="chevron-right" class="pointer-events-none absolute end-1 top-1/2 h-4 w-4 -translate-y-1/2 text-gray-400 transition-transform group-hover:translate-x-0.5 group-hover:text-primary-700" />
        </li>
        {/each}
    </ul>
{/snippet}

<div class="grid min-h-full grid-cols-1 content-start gap-x-10 gap-y-8 break-keep bg-white p-5 text-[0.9375rem]/6 sm:p-6 lg:grid-cols-3">
    <section class="m-0 lg:col-span-2">
        {@render heading(i18n.t('user.notice'))}
        <p class="mb-4">{@html i18n.t('user.notice_detail')}</p>
        {@render subheading(i18n.t('user.privacy_title'))}
        <ul class="mb-0 ms-4 marker:text-gray-400">
            <li>{@html i18n.t('user.privacy_1')}</li>
            <li>{@html i18n.t('user.privacy_2')}</li>
            <li>{@html i18n.t('user.privacy_3')}</li>
        </ul>
    </section>

    <section class="m-0">
        {@render heading(i18n.t('user.shortcuts'))}
        {@render subheading(i18n.t('user.freqeuently_used'))}
        {@render links(['freqeuently_used_1'])}
        <div class="mt-4">
            {@render subheading(i18n.t('user.usage'))}
            {@render links(['usage_1', 'usage_2', 'usage_3'])}
        </div>
    </section>

    <section class="m-0 lg:col-span-3">
        {@render heading(i18n.t('user.service_log'))}
        {#if !logs || logs.length === 0}
        <p class="m-0 py-4 text-center text-sm text-gray-500">{i18n.t(logs ? 'user.log_none' : 'user.log_loading')}</p>
        {:else}
        <div class="-mt-3 overflow-x-auto">
            <table class="w-full text-left text-sm">
                <thead class="text-gray-500">
                    <tr class="border-b border-gray-200 text-[0.8125rem]/5">
                        <th class="w-28 py-2 pe-4 font-semibold">{i18n.t('user.service')}</th>
                        <th class="py-2 font-semibold">{i18n.t('user.log')}</th>
                    </tr>
                </thead>
                <tbody class="divide-y divide-gray-100">
                    {#each logs as log}
                    <tr class="hover:bg-gray-50">
                        <td class="whitespace-nowrap py-2 pe-4 font-medium text-gray-900">{log.service}</td>
                        <td class="whitespace-nowrap py-2 text-gray-700"><span class="me-4 tabular-nums text-gray-500">{formatDate(log.created_at)}</span>{log.content}</td>
                    </tr>
                    {/each}
                </tbody>
            </table>
        </div>
        {/if}
    </section>
</div>
