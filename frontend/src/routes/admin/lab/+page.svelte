<script>
    import {
        Card,
        Table,
        TableHead,
        TableHeadCell,
        TableBody,
        TableBodyRow,
        TableBodyCell,
        Modal,
        Label,
        Input,
        Button,
        Alert,
        Select,
        Textarea,
        Icon,
    } from '#lib/components/ui/index.js';
    import PackageStatus from '#lib/components/PackageStatus.svelte';
    import { get } from '#lib/translations.js';
    import { get as apiGet, post, del, qs } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { formatDate, PACKAGE_RE, MAX_PACKAGES } from '#lib/utils.js';

    import { onMount } from 'svelte';

    let { data } = $props();

    const i18n = get();

    // a group admin's admin account is named after their Linux user
    let user = $derived(data.admin);
    let labs = $derived(data.labs ?? []);

    // nfssudo commands shown as examples (descriptions are translated)
    const EXAMPLES = [
        ['chown', 'nfssudo chown -R minsu /data/lab-a/project'],
        ['chown_group', 'nfssudo chown -R minsu:lab-a /data/lab-a/project'],
        ['chgrp', 'nfssudo chgrp -R lab-a /data/lab-a/shared'],
        ['chmod', 'nfssudo chmod -R g+rwX /data/lab-a/shared'],
        ['chmod_octal', 'nfssudo chmod 2770 /data/lab-a/shared'],
        ['rm', 'nfssudo rm -r /data/lab-a/old-results'],
        ['takeover', 'nfssudo takeover -R /home/minsu/thesis'],
        ['fixperm', 'nfssudo fixperm /data/lab-a/shared'],
        ['log', 'nfssudo log'],
    ];

    // ---- recent activity -------------------------------------------------------------------
    /** @type {number | ''} */
    let activityLab = $state('');
    let activity = $state(null);
    /** @type {string | null} */
    let activityError = $state(null);
    let activityLoading = $state(false);

    async function refreshActivity() {
        if (activityLab === '') {
            activity = [];
            return;
        }
        activityLoading = true;
        activityError = null;
        const response = await apiGet(`lab/activity${qs({ group_pk: activityLab })}`);
        activityLoading = false;
        if (response.ok && Array.isArray(response.data)) {
            activity = response.data;
        } else {
            activity = [];
            activityError = errorText(i18n, response.data?.error, 'user.lab.activity_error', response.status);
        }
    }

    /** @param {Event & { currentTarget: HTMLSelectElement }} event */
    function changeLab(event) {
        activityLab = Number(event.currentTarget.value);
        activity = null;
        refreshActivity();
    }

    onMount(() => {
        if (labs.length > 0) {
            activityLab = labs[0].group_pk;
            refreshActivity();
        } else {
            activity = [];
        }
    });
</script>


<div class="grid grid-cols-1 xl:grid-cols-2 gap-4 p-4 w-full">
    <!-- labs I administer -->
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 xl:col-span-2">
        <h5 class="mb-2 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.title')}</h5>
        <p class="mb-4 text-sm">{i18n.t('user.lab.intro')}</p>
        <Table>
            <TableHead>
                <TableHeadCell>{i18n.t('user.lab.lab')}</TableHeadCell>
                <TableHeadCell>{i18n.t('user.lab.labadm_group')}</TableHeadCell>
            </TableHead>
            <TableBody class="divide-y">
                {#each labs as lab (lab.group_pk)}
                <TableBodyRow>
                    <TableBodyCell>{lab.group}</TableBodyCell>
                    <TableBodyCell>{#if lab.labadm_group}<code>{lab.labadm_group}</code>{:else}<span class="text-gray-400">-</span>{/if}</TableBodyCell>
                </TableBodyRow>
                {:else}
                <TableBodyRow>
                    <TableBodyCell colspan="2" class="text-center">{i18n.t('user.lab.no_labs')}</TableBodyCell>
                </TableBodyRow>
                {/each}
            </TableBody>
        </Table>
    </Card>

    <!-- nfssudo help -->
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 xl:col-span-2">
        <h5 class="mb-2 text-2xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.nfssudo_title')}</h5>
        <p class="mb-3 text-sm">{@html i18n.t('user.lab.nfssudo_intro')}</p>
        <ul class="mb-4 list-disc space-y-1 ps-5 text-sm">
            <li>{@html i18n.t('user.lab.rule_group')}</li>
            <li>{@html i18n.t('user.lab.rule_root')}</li>
            <li>{@html i18n.t('user.lab.rule_password')}</li>
            <li>{@html i18n.t('user.lab.rule_paths')}</li>
            <li>{@html i18n.t('user.lab.rule_chown')}</li>
            <li>{@html i18n.t('user.lab.rule_modes')}</li>
            <li>{@html i18n.t('user.lab.rule_symlinks')}</li>
            <li>{@html i18n.t('user.lab.rule_owner_node')}</li>
            <li>{@html i18n.t('user.lab.rule_audit')}</li>
        </ul>
        <h6 class="mb-2 text-lg font-semibold text-gray-900">{i18n.t('user.lab.examples')}</h6>
        <div class="overflow-x-auto">
            <table class="w-full text-sm text-left">
                <tbody class="divide-y divide-gray-200">
                    {#each EXAMPLES as [key, command] (key)}
                    <tr>
                        <td class="py-2 pe-4 align-top"><code class="block whitespace-nowrap rounded bg-gray-900 px-2 py-1 text-gray-100">{command}</code></td>
                        <td class="py-2 align-top">{@html i18n.t(`user.lab.ex_${key}`)}</td>
                    </tr>
                    {/each}
                </tbody>
            </table>
        </div>
        <p class="mt-3 text-sm">{@html i18n.t('user.lab.output_hint')}</p>
    </Card>

    <!-- owner-lab sudo and local scratch -->
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <h5 class="mb-2 text-xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.sudo_title')}</h5>
        <p class="mb-3 text-sm">{@html i18n.t('user.lab.sudo_text')}</p>
        <Alert color="yellow">{i18n.t('user.lab.sudo_warning')}</Alert>
        <p class="mt-3 text-sm">{@html i18n.t('user.lab.sudo_shared')}</p>
    </Card>
    <Card size="xl" class="p-4 sm:p-6 text-gray-500">
        <h5 class="mb-2 text-xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.scratch_title')}</h5>
        <p class="text-sm">{@html i18n.t('user.lab.scratch_text')}</p>
    </Card>

    <!-- recent activity -->
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 xl:col-span-2">
        <div class="flex flex-wrap justify-between items-center gap-3 mb-4">
            <h5 class="text-2xl font-bold tracking-tight text-gray-900">{i18n.t('user.lab.activity_title')}</h5>
            <div class="flex items-center gap-2">
                {#if labs.length > 1}
                <Select bind:value={activityLab} onchange={changeLab} class="w-48" aria-label={i18n.t('user.lab.lab')}>
                    {#each labs as lab (lab.group_pk)}
                    <option value={lab.group_pk}>{lab.group}</option>
                    {/each}
                </Select>
                {/if}
                <Button size="sm" color="alternative" onclick={refreshActivity} disabled={activityLoading || activityLab === ''}>{i18n.t('user.lab.refresh')}</Button>
            </div>
        </div>
        {#if activityError}
        {#key activityError}
        <Alert color="red" class="mb-4" dismissable>{activityError}</Alert>
        {/key}
        {/if}
        <div class="max-h-[32rem] overflow-y-auto">
            <Table>
                <TableHead>
                    <TableHeadCell width="180px">{i18n.t('user.lab.time')}</TableHeadCell>
                    <TableHeadCell width="140px">{i18n.t('user.username')}</TableHeadCell>
                    <TableHeadCell>{i18n.t('user.lab.content')}</TableHeadCell>
                </TableHead>
                <TableBody class="divide-y">
                    {#if !activity}
                    <TableBodyRow>
                        <TableBodyCell colspan="3" class="text-center">{i18n.t('user.log_loading')}</TableBodyCell>
                    </TableBodyRow>
                    {:else if activity.length === 0}
                    <TableBodyRow>
                        <TableBodyCell colspan="3" class="text-center">{i18n.t('user.lab.activity_none')}</TableBodyCell>
                    </TableBodyRow>
                    {:else}
                    {#each activity as line, i (i)}
                    <TableBodyRow>
                        <TableBodyCell class="align-top text-xs">{line.created_at ? formatDate(line.created_at) : '-'}</TableBodyCell>
                        <TableBodyCell class="align-top">{line.username ?? '-'}</TableBodyCell>
                        <TableBodyCell class="align-top whitespace-normal break-all font-mono text-xs">{line.content}</TableBodyCell>
                    </TableBodyRow>
                    {/each}
                    {/if}
                </TableBody>
            </Table>
        </div>
    </Card>

</div>
