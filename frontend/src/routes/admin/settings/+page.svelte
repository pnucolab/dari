<script>
    import { invalidateAll } from '$app/navigation';
    import { get } from '#lib/translations.js';
    import { post, toObject } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { validIp, normalizeForwardPorts, barGradient, applyTheme, THEME_DEFAULTS } from '#lib/utils.js';
    import { onDestroy } from 'svelte';
    import Icon from '#lib/components/ui/Icon.svelte';
    import {
        Card,
        Label,
        Input,
        Fileupload,
        Button,
        Alert,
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

    // Top bar: 1..BAR_MAX segments, `#rrggbb:width,...` (widths relative to their sum)
    const BAR_MAX = 8;
    /** @type {{ color: string, width: number }[]} */
    let bar = $state([]);
    $effect.pre(() => {
        bar = String(defaults.bar || '#00b600:66.3,#0047b4:33.7').split(',').map((seg) => {
            const [color, width] = seg.split(':');
            return { color: color.trim(), width: Number(width) };
        });
    });
    let barTotal = $derived(bar.reduce((a, s) => a + (Number(s.width) > 0 ? Number(s.width) : 0), 0));
    let barValue = $derived(bar.map((s) => `${s.color}:${s.width}`).join(','));
    /** @param {number} w */
    const share = (w) => (barTotal > 0 && Number(w) > 0 ? Math.round((Number(w) / barTotal) * 1000) / 10 : 0);

    let success = $state(false);
    /** @type {string | null} translated error message */
    let error = $state(null);
    let saving = $state(false);

    const LOGO_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/svg+xml'];

    /** @param {File} file @returns {Promise<string>} data URL */
    function readAsDataURL(file) {
        return new Promise((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = () => resolve(String(reader.result));
            reader.onerror = () => reject(reader.error);
            reader.readAsDataURL(file);
        });
    }

    async function handleSubmit(event) {
        event.preventDefault();
        success = false;
        error = null;
        const formdata = new FormData(event.currentTarget);
        const body = toObject(formdata);

        if (bar.length === 0 || bar.length > BAR_MAX || bar.some((s) => !(Number(s.width) > 0 && Number(s.width) <= 1000))) {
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

        // the logo is sent as a data URL only when a new file was chosen
        const logo = formdata.get('logo');
        delete body.logo;
        if (logo instanceof File && logo.size > 0) {
            if (!LOGO_TYPES.includes(logo.type)) {
                error = i18n.t('admin.settings.error');
                return;
            }
            body.logo = await readAsDataURL(logo);
        }

        saving = true;
        const response = await post('defaults', body);
        saving = false;
        if (response.ok) {
            success = true;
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
                <Fileupload name="logo" accept="image/png,image/jpeg,image/gif,image/svg+xml" />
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
                    <input type="color" name="theme_primary" bind:value={themePrimary} class="h-9 w-16 cursor-pointer rounded border border-gray-300" />
                </div>
                <div class="grid gap-2">
                    <Label>{i18n.t('admin.settings.theme_secondary')}</Label>
                    <input type="color" name="theme_secondary" bind:value={themeSecondary} class="h-9 w-16 cursor-pointer rounded border border-gray-300" />
                </div>
            </div>
            <div class="grid gap-2 mb-3">
                <Label>{i18n.t('admin.settings.bar_color')}</Label>
                <div class="flex flex-wrap items-center gap-x-6 gap-y-2">
                    {#each bar as seg, i (i)}
                    <div class="flex items-center gap-2">
                        <input type="color" bind:value={seg.color} class="h-9 w-12 cursor-pointer rounded border border-gray-300"
                            aria-label="{i18n.t('admin.settings.bar_color')} {i + 1}" />
                        <Input type="number" min="0.1" max="1000" step="0.1" class="w-24" bind:value={seg.width}
                            aria-label="{i18n.t('admin.settings.bar_width')} {i + 1}" />
                        <span class="w-14 text-sm text-gray-500">{share(seg.width)}%</span>
                        {#if bar.length > 1}
                        <button type="button" class="rounded p-1 text-gray-500 hover:bg-gray-100" title={i18n.t('common.delete')}
                            aria-label={i18n.t('common.delete')} onclick={() => bar.splice(i, 1)}><Icon name="trash-bin" class="w-4 h-4" /></button>
                        {/if}
                    </div>
                    {/each}
                    {#if bar.length < BAR_MAX}
                    <button type="button" class="rounded p-1 text-gray-500 hover:bg-gray-100" title={i18n.t('common.add')}
                        aria-label={i18n.t('common.add')}
                        onclick={() => bar.push({ color: bar[bar.length - 1]?.color ?? '#94a3b8', width: 10 })}><Icon name="plus" class="w-4 h-4" /></button>
                    {/if}
                </div>
                <input type="hidden" name="bar" value={barValue} />
                <div class="h-2 w-full rounded" style="background: {barGradient(bar)};"></div>
            </div>
            <div class="grid gap-2 mb-3">
                <Label>{i18n.t('admin.settings.gid')}</Label>
                <Input type="text" name="gid" value={defaults.gid} />
            </div>
            <div class="grid gap-2 mb-5">
                <Label>{i18n.t('admin.settings.shell')}</Label>
                <Input type="text" name="shell" value={defaults.shell} />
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