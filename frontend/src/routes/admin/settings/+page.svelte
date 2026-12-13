<script>
    import { invalidateAll } from '$app/navigation';
    import { get } from '#lib/translations.js';
    import { post, toObject } from '#lib/api.js';
    import { errorText } from '#lib/errors.js';
    import { validIp, normalizeForwardPorts } from '#lib/utils.js';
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

    // Top bar: two colors, the shares always add up to 100%
    let barColor1 = $state('#00b600');
    let barColor2 = $state('#0047b4');
    let barRatio1 = $state(66.3);
    $effect.pre(() => {
        barColor1 = defaults.bar_color1 || '#00b600';
        barColor2 = defaults.bar_color2 || '#0047b4';
        barRatio1 = Number(defaults.bar_ratio ?? 66.3);
    });
    let barRatio2 = $derived(Math.round((100 - barRatio1) * 10) / 10);
    const clamp = (v) => Math.min(100, Math.max(0, Math.round(Number(v) * 10) / 10 || 0));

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
                <p class="text-sm text-gray-500 md:col-span-2">{i18n.t('admin.settings.otp_hint')}</p>
            </div>
            <div class="grid gap-2 mb-3">
                <Label>{i18n.t('admin.settings.bar_color')}</Label>
                <div class="flex flex-wrap items-center gap-6">
                    <div class="flex items-center gap-2">
                        <input type="color" name="bar_color1" bind:value={barColor1} class="h-9 w-12 cursor-pointer rounded border border-gray-300" />
                        <Input type="number" min="0" max="100" step="0.1" class="w-24" value={barRatio1}
                            oninput={(e) => barRatio1 = clamp(e.currentTarget.value)} />
                        <span>%</span>
                    </div>
                    <div class="flex items-center gap-2">
                        <input type="color" name="bar_color2" bind:value={barColor2} class="h-9 w-12 cursor-pointer rounded border border-gray-300" />
                        <Input type="number" min="0" max="100" step="0.1" class="w-24" value={barRatio2}
                            oninput={(e) => barRatio1 = clamp(100 - Number(e.currentTarget.value))} />
                        <span>%</span>
                    </div>
                </div>
                <input type="hidden" name="bar_ratio" value={barRatio1} />
                <div class="h-2 w-full rounded" style="background: linear-gradient(90deg, {barColor1} 0%, {barColor1} {barRatio1}%, {barColor2} {barRatio1}%, {barColor2} 100%);"></div>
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