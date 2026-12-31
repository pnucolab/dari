<script>
    import {
        Card,
        Table,
        TableHead,
        TableHeadCell,
        TableBody,
        TableBodyRow,
        TableBodyCell,
        Checkbox,
        Button,
        Modal,
        Alert,
        Icon,
    } from '#lib/components/ui/index.js';
    import { invalidateAll } from '$app/navigation';
    import { get } from '#lib/translations.js';
    import { put, del } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { formatDate } from '#lib/utils.js';

    let { data } = $props();

    const i18n = get();

    let scopes = $derived(data.scopes ?? []);
    /** @type {string | null} */
    let error = $state(null);
    let busy = $state(false);

    /** @type {{ scope: any, client: any } | null} */
    let blocking = $state(null);
    let blockModal = $state(false);

    /** @param {any} scope @param {Event & { currentTarget: HTMLInputElement }} event */
    async function toggleSelfRegistration(scope, event) {
        const on = event.currentTarget.checked;
        busy = true;
        error = null;
        const response = await put('group/oauth', { scope_id: scope.id, self_registration: on });
        busy = false;
        if (!response.ok) {
            error = errorText(i18n, response.data?.error, 'user.oauth.error', response.status);
        }
        await invalidateAll();
    }

    async function confirmBlock() {
        if (!blocking) return;
        busy = true;
        error = null;
        const response = await del('group/oauth', { scope_id: blocking.scope.id, client: blocking.client.id });
        busy = false;
        blocking = null;
        if (!response.ok) {
            error = errorText(i18n, response.data?.error, 'user.oauth.error', response.status);
        }
        await invalidateAll();
    }
</script>

<Modal title={i18n.t('common.confirm')} bind:open={blockModal} size="xs" autoclose>
    <div class="text-center">
        <Icon name="exclamation-circle" class="mx-auto mb-4 text-gray-400 w-12 h-12 dark:text-gray-200" />
        <h3 class="mb-2 text-lg font-normal text-gray-500 dark:text-gray-400">{i18n.t('user.oauth.block_confirm')}</h3>
        <p class="mb-5 break-all font-medium text-gray-900 dark:text-white">{blocking?.client.name}</p>
        <Button color="red" onclick={confirmBlock}>{i18n.t('common.yes')}</Button>
        <Button color="alternative" onclick={() => (blocking = null)}>{i18n.t('common.no')}</Button>
    </div>
</Modal>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    {#if error}
        <Alert color="red">{error}</Alert>
    {/if}
    {#if data.error}
        <Alert color="red">{i18n.t('user.oauth.error')}</Alert>
    {:else if scopes.length === 0}
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">{i18n.t('user.oauth.none')}</Card>
    {/if}
    {#each scopes as scope (scope.id)}
        <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
            <div class="mb-4 flex flex-wrap items-center justify-between gap-2">
                <div>
                    <h3 class="text-lg font-semibold text-gray-900 dark:text-white">{scope.name}</h3>
                    <div class="font-mono text-sm">{scope.scope} · {scope.audience}</div>
                    <div class="text-sm">{scope.groups.join(', ')}</div>
                </div>
                <label class="flex items-center text-sm font-medium text-gray-900 dark:text-white">
                    <Checkbox checked={scope.self_registration} disabled={busy}
                        onchange={(/** @type {any} */ e) => toggleSelfRegistration(scope, e)} />
                    {i18n.t('user.oauth.self_registration')}
                </label>
            </div>
            <Table hoverable={true}>
                <TableHead>
                    <TableHeadCell>{i18n.t('user.oauth.client')}</TableHeadCell>
                    <TableHeadCell>{i18n.t('user.oauth.redirect')}</TableHeadCell>
                    <TableHeadCell>{i18n.t('user.oauth.registered')}</TableHeadCell>
                    <TableHeadCell>{i18n.t('user.oauth.users')}</TableHeadCell>
                    <TableHeadCell>{i18n.t('user.oauth.last_used')}</TableHeadCell>
                    <TableHeadCell width="100px">{i18n.t('common.actions')}</TableHeadCell>
                </TableHead>
                <TableBody class="divide-y">
                    {#if scope.clients.length === 0}
                        <TableBodyRow>
                            <TableBodyCell colspan="6" class="text-center">{i18n.t('user.oauth.no_clients')}</TableBodyCell>
                        </TableBodyRow>
                    {/if}
                    {#each scope.clients as client (client.id)}
                        <TableBodyRow>
                            <TableBodyCell class="max-w-xs break-all whitespace-normal">
                                <div class="font-medium text-gray-900 dark:text-white">{client.name}</div>
                                <div class="font-mono text-xs">{client.client_id}</div>
                                {#if client.self_registered}
                                    <span class="text-xs text-blue-700 dark:text-blue-400">{i18n.t('user.oauth.self_registered')}</span>
                                {/if}
                            </TableBodyCell>
                            <TableBodyCell class="max-w-xs break-all whitespace-normal font-mono text-xs">
                                {#each client.redirect_uris as uri}<div>{uri}</div>{/each}
                            </TableBodyCell>
                            <TableBodyCell>{formatDate(client.created_at)}</TableBodyCell>
                            <TableBodyCell>{client.users}</TableBodyCell>
                            <TableBodyCell>{client.last_used ? formatDate(client.last_used) : '-'}</TableBodyCell>
                            <TableBodyCell>
                                <Button pill outline size="xs" color="red" disabled={busy}
                                    onclick={() => { blocking = { scope, client }; blockModal = true; }}>
                                    {i18n.t('user.oauth.block')}
                                </Button>
                            </TableBodyCell>
                        </TableBodyRow>
                    {/each}
                </TableBody>
            </Table>
        </Card>
    {/each}
</div>
