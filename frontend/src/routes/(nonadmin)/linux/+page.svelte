<script>
    import { get } from '#lib/translations.js';

    let { data } = $props();

    const i18n = get();
</script>

<main class="p-10">
    <section id="about">
        <h1>{i18n.t('user.linux_title')}</h1>
        <p>{i18n.t('user.linux_content_2')}</p>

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

        <p>{@html i18n.t('user.linux_content_3')}</p>
    </section>

    <section id="connect">
        <h1>{i18n.t('user.linux_connect_title')}</h1>
        <p>{i18n.t('user.linux_connect_intro')}</p>

        <h2>{i18n.t('user.linux_connect_content_5')}</h2>
        <ul>
            <li>{@html i18n.t('user.linux_connect_content_6')}</li>
            <li>{@html i18n.t('user.linux_connect_content_7')}</li>
        </ul>
        <pre><code>{i18n.t('user.linux_connect_content_8')}</code></pre>
        <ul>
            <li>{@html i18n.t('user.linux_connect_content_9')}</li>
            <li>{@html i18n.t('user.linux_connect_content_10')}</li>
        </ul>

        <h2>{i18n.t('user.linux_connect_content_11')}</h2>
        <ul>
            <li>{@html i18n.t('user.linux_connect_content_12')}</li>
            <li>{@html i18n.t('user.linux_connect_content_13')}</li>
            <li>
                {@html i18n.t('user.linux_connect_content_14')}
                <img src="/vscode-remote-ssh.png" alt="VSCode Remote SSH" />
            </li>
            <li>{@html i18n.t('user.linux_connect_content_15')}</li>
            <li>{@html i18n.t('user.linux_connect_content_16')}</li>
        </ul>
        <pre><code>{i18n.t('user.linux_connect_content_8')}</code></pre>
        <ul>
            <li>{@html i18n.t('user.linux_connect_content_17')}</li>
            <li>{@html i18n.t('user.linux_connect_content_18')}</li>
            <li>{@html i18n.t('user.linux_connect_content_19')}</li>
            <li>{@html i18n.t('user.linux_connect_content_20')}</li>
            <li>{@html i18n.t('user.linux_connect_content_21')}</li>
        </ul>
    </section>

    <section id="ssh-key">
        <h1>{i18n.t('user.linux_ssh-key_title')}</h1>
        <p>{i18n.t('user.linux_ssh-key_content_1')}</p>

        <h2>{i18n.t('user.linux_ssh-key_content_2')}</h2>
        <ul>
            <li>{@html i18n.t('user.linux_ssh-key_content_3')}</li>
            <li>
                {@html i18n.t('user.linux_ssh-key_content_4')}
                <pre><code>ssh-keygen</code></pre>
            </li>
            <li>
                {@html i18n.t('user.linux_ssh-key_content_5')}
                <ul class="mt-1 mb-2">
                    <li>{@html i18n.t('user.linux_ssh-key_content_6')}: <code>id_rsa</code></li>
                    <li>{@html i18n.t('user.linux_ssh-key_content_7')}: <code>id_rsa.pub</code></li>
                </ul>
            </li>
            <li>{@html i18n.t('user.linux_ssh-key_content_8')}</li>
        </ul>

        <h2>{i18n.t('user.linux_ssh-key_content_9')}</h2>
        <ul>
            <li>{@html i18n.t('user.linux_ssh-key_content_10')}</li>
            <li>{@html i18n.t('user.linux_ssh-key_content_11')}</li>
            <li>{@html i18n.t('user.linux_ssh-key_content_12')}</li>
        </ul>

        <p>{@html i18n.t('user.linux_ssh-key_content_13')}</p>
    </section>
</main>
