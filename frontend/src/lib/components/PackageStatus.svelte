<script>
    /*
        Status of a package request (`GET /api/package-requests` item): a colored badge,
        who decided it and when, the staff note and the node's output (collapsed).
    */
    import { get } from '#lib/translations.js';
    import { formatDate } from '#lib/utils.js';

    let { request } = $props();

    const i18n = get();

    const colors = {
        pending: 'bg-yellow-100 text-yellow-800',
        approved: 'bg-blue-100 text-blue-800',
        rejected: 'bg-gray-200 text-gray-700',
        done: 'bg-green-100 text-green-800',
        failed: 'bg-red-100 text-red-800',
    };

    let color = $derived(colors[request.status] ?? 'bg-gray-100 text-gray-700');
    // `result` is text; anything else is shown as JSON
    let output = $derived(request.result == null || request.result === '' ? ''
        : typeof request.result === 'string' ? request.result : JSON.stringify(request.result, null, 2));
</script>

<span class="inline-block rounded px-2 py-0.5 text-xs font-semibold {color}">{i18n.t(`common.package.status_${request.status}`)}</span>
{#if request.status === 'approved'}
<span class="ms-1 text-xs font-normal text-gray-500">{i18n.t('common.package.running')}</span>
{/if}
{#if request.decided_by || request.decided_at}
<div class="mt-1 text-xs font-normal text-gray-500">
    {i18n.t('common.package.decided', { by: request.decided_by ?? '-', at: request.decided_at ? formatDate(request.decided_at) : '-' })}
</div>
{/if}
{#if request.note}
<div class="mt-1 text-xs font-normal text-gray-700 whitespace-pre-wrap">{i18n.t('common.package.note')}: {request.note}</div>
{/if}
{#if output}
<details class="mt-1 text-xs font-normal">
    <summary class="cursor-pointer text-blue-700 hover:underline">{i18n.t('common.package.output')}</summary>
    <pre class="mt-1 max-h-64 max-w-xl overflow-auto rounded bg-gray-900 p-2 text-gray-100 whitespace-pre-wrap break-all">{output}</pre>
</details>
{/if}
