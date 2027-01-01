<script>
    import { Card } from '#lib/components/ui/index.js';
    import { get } from '#lib/translations.js';

    let { data } = $props();

    const i18n = get();
</script>

<div class="p-4">
    <Card size="xl" class="p-4 sm:p-6 text-gray-500 dark:text-gray-400">
        <h5 class="mb-5 text-2xl font-bold tracking-tight text-gray-900 dark:text-white">{i18n.t('user.otp.title')}</h5>
        <dl class="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-3">
            <dt class="font-medium text-gray-900 dark:text-white">{i18n.t('user.otp.status')}</dt>
            <dd>
                {#if data.user?.mfa_enrolled}
                <span class="rounded px-2 py-0.5 text-sm font-medium bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-300">{i18n.t('user.otp.enrolled')}</span>
                {:else}
                <span class="rounded px-2 py-0.5 text-sm font-medium bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-300">{i18n.t('user.otp.not_enrolled')}</span>
                {/if}
            </dd>
            <dt class="font-medium text-gray-900 dark:text-white">{i18n.t('user.otp.used_for')}</dt>
            <dd>{i18n.t('user.otp.used_for_value')}</dd>
            <dt class="font-medium text-gray-900 dark:text-white">{i18n.t('user.otp.reset')}</dt>
            <dd>{i18n.t('user.otp.reset_value')}</dd>
        </dl>
    </Card>
</div>
