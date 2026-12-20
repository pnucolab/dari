<script>
    import { invalidateAll } from '$app/navigation';
    import { get } from '#lib/translations.js';
    import { post, toObject } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { validIp, normalizeForwardPorts, applyTheme, THEME_DEFAULTS, parseBar, validBar, IMAGE_ACCEPT, imageDataURL } from '#lib/utils.js';
    import BarEditor from '#lib/components/BarEditor.svelte';
    import ColorInput from '#lib/components/ColorInput.svelte';
    import { onDestroy } from 'svelte';
    import {
        Card,
        Label,
        Input,
        Fileupload,
        Button,
        Alert,
        Checkbox,
    } from '#lib/components/ui/index.js';
    let { data } = $props();

    const i18n = get();

    let defaults = $derived(data.defaults);

    // theme colors: previewed while picked; leaving the page restores the saved ones
    let themePrimary = $state(THEME_DEFAULTS.primary);
    let themeSecondary = $state(THEME_DEFAULTS.secondary);
    $effect.pre(() => {
        themePrimary = defaults.theme_primary || THEME_DEFAULTS.primary;
        themeSecondary = defaults.theme_secondary || THEME_DEFAULTS.secondary;
    });
    $effect(() => applyTheme(themePrimary, themeSecondary));
    onDestroy(() => applyTheme(data.brand?.theme_primary, data.brand?.theme_secondary));

    let registrationOpen = $state(true);
    $effect.pre(() => {
        registrationOpen = defaults.registration_open !== 'false';
    });

    // Top bar segments
    /** @type {{ color: string, width: number }[]} */
    let bar = $state([]);
    $effect.pre(() => {
        bar = parseBar(defaults.bar);
    });

    let success = $state(false);
    /** @type {string | null} translated error message */
    let error = $state(null);
    let saving = $state(false);

    // a separate favicon replaces the one converted from the logo
    let removeFavicon = $state(false);

    async function handleSubmit(event) {
        event.preventDefault();
        success = false;
        error = null;
        const formdata = new FormData(event.currentTarget);
        const body = toObject(formdata);

        if (!validBar(bar)) {
            error = i18n.t('common.error.invalid_bar');
            return;
        }

        // WireGuard MTU: empty = node default (1420)
        const mtu = String(body.wg_mtu ?? '').trim();
        if (mtu !== '' && !(/^\d+$/.test(mtu) && Number(mtu) >= 1280 && Number(mtu) <= 8920)) {
            error = i18n.t('common.error.invalid_wg_mtu');
            return;
        }
        body.wg_mtu = mtu;

        // access log retention: "" = default (400), else 190..3650 days
        const retention = String(body.log_retention_days ?? '').trim();
        if (retention !== '' && !(/^\d+$/.test(retention) && Number(retention) >= 190 && Number(retention) <= 3650)) {
            error = i18n.t('common.error.invalid_log_retention_days');
            return;
        }
        body.log_retention_days = retention;

        // the DARI host's address in its building's NFS network: empty clears it
        const nfsIp = String(body.central_nfs_ip ?? '').trim();
        if (nfsIp !== '' && !validIp(nfsIp)) {
            error = i18n.t('common.error.invalid_central_nfs_ip');
            return;
        }
        body.central_nfs_ip = nfsIp;

        // extra TCP ports between sites: "" or a comma list (sent normalized)
        const ports = normalizeForwardPorts(String(body.site_forward_ports ?? ''));
        if (ports === null) {
            error = i18n.t('common.error.invalid_forward_ports');
            return;
        }
        body.site_forward_ports = ports;
        body.registration_open = registrationOpen;

        // logo / favicon: sent as data URLs only when a new file was chosen
        for (const key of ['logo', 'favicon']) {
            const file = formdata.get(key);
            delete body[key];
            if (file instanceof File && file.size > 0) {
                const url = await imageDataURL(file);
                if (!url) {
                    error = i18n.t(`common.error.invalid_${key}`);
                    return;
                }
                body[key] = url;
            }
        }
        if (removeFavicon && body.favicon === undefined) body.favicon = '';

        saving = true;
        const response = await post('defaults', body);
        saving = false;
        if (response.ok) {
            success = true;
            removeFavicon = false;
            // the navbar shows the logo, the site name and the bar colors
            await invalidateAll();
        } else {
            error = errorText(i18n, response.data?.error, 'admin.settings.error', response.status);
        }
    }
</script>

<div class="p-4 w-full">
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t('admin.menu.settings')}</h5>
        <form onsubmit={handleSubmit}>
            <div class="grid gap-2 mb-3">
                <Label>{i18n.t('admin.settings.logo')}</Label>
                <Fileupload name="logo" accept={IMAGE_ACCEPT} />
            </div>
            <div class="grid gap-2 mb-3">
                <Label>{i18n.t('admin.settings.favicon')}</Label>
                <div class="flex items-center gap-3">
                    {#if data.brand?.favicon}
                    <img src="/api/favicon.png?v={data.brand.favicon}" alt="" class="w-8 h-8 shrink-0 {removeFavicon ? 'opacity-30' : ''}" />
                    {/if}
                    <Fileupload name="favicon" accept={IMAGE_ACCEPT} />
                    {#if defaults.favicon}
                    <Button color={removeFavicon ? 'alternative' : 'red'} size="sm" class="shrink-0" onclick={() => (removeFavicon = !removeFavicon)}>{removeFavicon ? i18n.t('common.cancel') : i18n.t('common.delete')}</Button>
                    {/if}
                </div>
            </div>
            <div class="grid gap-2 mb-3">
                <Label>{i18n.t('admin.settings.sitename')}</Label>
                <Input type="text" name="sitename" value={defaults.sitename} required />
            </div>
            <div class="grid gap-2 mb-3">
                <Label>{i18n.t('admin.settings.sitename_en')}</Label>
                <Input type="text" name="sitename_en" value={defaults.sitename_en ?? ''} />
            </div>
            <div class="grid gap-2 mb-3 md:grid-cols-2">
                <div class="grid gap-2">
                    <Label>{i18n.t('admin.settings.otp_issuer')}</Label>
                    <Input type="text" name="otp_issuer" maxlength="64" placeholder="DARI" value={defaults.otp_issuer ?? ''} />
                </div>
                <div class="grid gap-2">
                    <Label>{i18n.t('admin.settings.otp_host')}</Label>
                    <Input type="text" name="otp_host" maxlength="253" value={defaults.otp_host ?? ''} />
                </div>
            </div>
            <div class="grid gap-2 mb-3 md:grid-cols-2">
                <div class="grid gap-2">
                    <Label>{i18n.t('admin.settings.theme_primary')}</Label>
                    <ColorInput name="theme_primary" bind:value={themePrimary} label={i18n.t('admin.settings.theme_primary')} />
                </div>
                <div class="grid gap-2">
                    <Label>{i18n.t('admin.settings.theme_secondary')}</Label>
                    <ColorInput name="theme_secondary" bind:value={themeSecondary} label={i18n.t('admin.settings.theme_secondary')} />
                </div>
            </div>
            <div class="grid gap-2 mb-3">
                <Label>{i18n.t('admin.settings.bar_color')}</Label>
                <BarEditor bind:bar primary={themePrimary} secondary={themeSecondary} />
            </div>
            <div class="grid gap-2 mb-3">
                <Label>{i18n.t('admin.settings.gid')}</Label>
                <Input type="text" name="gid" value={defaults.gid} />
            </div>
            <div class="grid gap-2 mb-5">
                <Label>{i18n.t('admin.settings.shell')}</Label>
                <Input type="text" name="shell" value={defaults.shell} />
            </div>
            <div class="flex items-center mb-5">
                <Checkbox id="registration_open" bind:checked={registrationOpen} />
                <Label for="registration_open">{i18n.t('admin.settings.registration_open')}</Label>
            </div>
            <div class="grid gap-2 mb-5">
                <Label>{i18n.t('admin.settings.allowed_domains')}</Label>
                <Input type="text" name="allowed_email_domains" value={defaults.allowed_email_domains} />
            </div>
            <div class="grid gap-2 mb-5">
                <Label>{i18n.t('admin.settings.wg_mtu')}</Label>
                <Input type="number" name="wg_mtu" min="1280" max="8920" step="1" placeholder="1420" value={defaults.wg_mtu ?? ''} class="max-w-48" />
                <p class="text-sm text-gray-500">{i18n.t('admin.settings.wg_mtu_hint')}</p>
            </div>
            <div class="grid gap-2 mb-5">
                <Label for="central_nfs_ip">{i18n.t('admin.settings.central_nfs_ip')}</Label>
                <Input type="text" id="central_nfs_ip" name="central_nfs_ip" placeholder="192.168.10.5" value={defaults.central_nfs_ip ?? ''} class="max-w-64" autocomplete="off" />
                <p class="text-sm text-gray-500">{i18n.t('admin.settings.central_nfs_ip_hint')}</p>
            </div>
            <div class="grid gap-2 mb-5">
                <Label for="log_retention_days">{i18n.t('admin.settings.log_retention_days')}</Label>
                <Input type="number" id="log_retention_days" name="log_retention_days" min="190" max="3650" step="1" placeholder="400" value={defaults.log_retention_days ?? ''} class="max-w-48" />
                <p class="text-sm text-gray-500">{i18n.t('admin.settings.log_retention_days_hint')}</p>
            </div>
            <div class="grid gap-2 mb-5">
                <Label for="site_forward_ports">{i18n.t('admin.settings.site_forward_ports')}</Label>
                <Input type="text" id="site_forward_ports" name="site_forward_ports" placeholder="22,8888" value={defaults.site_forward_ports ?? ''} class="max-w-64" autocomplete="off" />
                <p class="text-sm text-gray-500">{i18n.t('admin.settings.site_forward_ports_hint')}</p>
            </div>
            {#if success}
            <Alert class="mb-4" color="green" dismissable onclose={() => success = false}>{i18n.t('admin.settings.saved')}</Alert>
            {/if}
            {#if error}
            {#key error}
            <Alert class="mb-4" color="red" dismissable>{error}</Alert>
            {/key}
            {/if}
            <div class="text-center mb-2">
                <Button type="submit" color="blue" class="w-32" disabled={saving}>{i18n.t('common.save')}</Button>
            </div>
        </form>
    </Card>
</div>