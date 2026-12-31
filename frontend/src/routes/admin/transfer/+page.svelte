<script>
    import {
        Card,
        Table,
        TableHead,
        TableHeadCell,
        TableBody,
        TableBodyRow,
        TableBodyCell,
        Input,
        Button,
        Alert,
    } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';
    import { post, toObject } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';

    const i18n = get();

    /** @type {string | null} */
    let actionError = $state(null);
    /** @type {string | null} */
    let actionOk = $state(null);
    let busy = $state(false);

    /** @param {SubmitEvent} event */
    async function transferUser(event) {
        event.preventDefault();
        const form = /** @type {HTMLFormElement} */ (event.currentTarget);
        const f = toObject(new FormData(form));
        busy = true;
        const response = await post('transfer', { username_from: f.username_from, username_to: f.username_to });
        busy = false;
        actionError = response.ok ? null : errorText(i18n, response.data?.error, 'admin.users.error', response.status);
        actionOk = response.ok ? i18n.t('admin.users.transfer_done') : null;
        if (response.ok) form.reset();
    }
</script>

<div class="grid grid-cols-1 gap-4 p-4 w-full">
    {#if actionError || actionOk}
    {#key actionError ?? actionOk}
    <Alert color={actionError ? 'red' : 'green'} dismissable>{actionError ?? actionOk}</Alert>
    {/key}
    {/if}
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <form onsubmit={transferUser}>
            <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('admin.users.transfer_title')}</h5>
            <Table class="text-center mb-5" hoverable={true}>
                <TableHead>
                    <TableHeadCell>{i18n.t('admin.users.transfer_from')}</TableHeadCell>
                    <TableHeadCell>{i18n.t('admin.users.transfer_to')}</TableHeadCell>
                    <TableHeadCell width="10%" style="min-width:80px">{i18n.t('common.actions')}</TableHeadCell>
                </TableHead>
                <TableBody class="divide-y">
                    <TableBodyRow>
                        <TableBodyCell><Input type="text" name="username_from" required autocomplete="off" /></TableBodyCell>
                        <TableBodyCell><Input type="text" name="username_to" required autocomplete="off" /></TableBodyCell>
                        <TableBodyCell><Button color="blue" type="submit" disabled={busy}>{i18n.t('admin.users.transfer')}</Button></TableBodyCell>
                    </TableBodyRow>
                </TableBody>
            </Table>
        </form>
    </Card>
</div>
