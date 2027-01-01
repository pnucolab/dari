<script>
    import { Alert, Button, Icon } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';

    let { data } = $props();

    const i18n = get();


    // VPN username: the Linux username, or the guest ID of a guest account
    let vpnName = $derived(data.user?.linux?.username ?? data.user?.username ?? '');
    let isGuest = $derived(!!data.user?.is_guest && !data.user?.linux);

</script>


<main class="p-10">
    <section id="about">
        <h1>{i18n.t('user.vpn_title')}</h1>
        <p>{i18n.t('user.vpn_content_1')} <strong>{i18n.t('user.vpn_content_2')}</strong>.</p>
        <p>{i18n.t('user.vpn_content_3')}</p>

        <table class="w-full text-sm text-left text-gray-500 dark:text-gray-400 border border-gray-200 dark:border-gray-700 mb-6">
            <thead class="text-xs text-gray-700 uppercase bg-gray-50 dark:bg-gray-700 dark:text-gray-400">
                <tr>
                    <th class="px-6 py-3">{i18n.t('user.linux_server_name')}</th>
                    <th class="px-6 py-3">{i18n.t('user.linux_server_ip')}</th>
                    <th class="px-6 py-3">{i18n.t('user.linux_server_port')}</th>
                </tr>
            </thead>
            <tbody>
                {#each data.servers as server}
                    <tr class="bg-white border-b dark:bg-gray-800 dark:border-gray-700">
                        <td class="px-6 py-4">{server.domainname}</td>
                        <td class="px-6 py-4">{server.ip}</td>
                        <td class="px-6 py-4">{server.port || '-'}</td>
                    </tr>
                {:else}
                    <tr class="bg-white dark:bg-gray-800">
                        <td class="px-6 py-4 text-center" colspan="3">{i18n.t('user.linux_server_none')}</td>
                    </tr>
                {/each}
            </tbody>
        </table>

        <p>{@html i18n.t('user.vpn_content_4')}</p>

        {#if isGuest}
            <Alert color="blue" class="mb-4">
                {#snippet icon()}<Icon name="info-circle-solid" class="w-5 h-5" />{/snippet}
                <span>{i18n.t('user.vpn_guest_note')}</span>
            </Alert>
        {/if}
    </section>

    <section id="openvpn">
        <h1>{i18n.t('user.vpn_openvpn_title')}</h1>
        <p>{i18n.t('user.vpn_openvpn_content_1')}</p>
        <ul>
            <li><a href="https://openvpn.net/client/">{i18n.t('user.vpn_openvpn_content_2')}</a></li>
        </ul>
        <p>{i18n.t('user.vpn_openvpn_content_3')}</p>

        <p class="text-center space-x-4">
            <Button href={data.profileUrl} color="blue" size="xl" download="client.ovpn" data-sveltekit-reload>{i18n.t('user.vpn_openvpn_content_4')}</Button>
        </p>

        <p>{i18n.t('user.vpn_openvpn_content_5')}</p>
        <ul>
            <li>Username: {i18n.t('user.vpn_openvpn_content_6')} ({i18n.t('user.vpn_username_is')} <code>{vpnName}</code>)</li>
            <li>Password: {i18n.t('user.vpn_openvpn_content_7')}</li>
        </ul>

        <p>{@html i18n.t('user.vpn_openvpn_content_8')}</p>
    </section>

    <section id="connect">
        <h1>{i18n.t('user.vpn_connect_title')}</h1>
        <p>{@html i18n.t('user.vpn_connect_content_1')}</p>
    </section>
</main>
