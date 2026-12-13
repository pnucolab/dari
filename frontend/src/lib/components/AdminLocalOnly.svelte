<script>
    /*
        Shown on the public origin for the admin panel and the first-run setup: both exist only
        on the local admin address (never named here).
    */
    import { get } from '#lib/translations.js';
    import { Card, Button } from '#lib/components/ui/index.js';
    import Icon from '#lib/components/ui/Icon.svelte';

    const i18n = get();
</script>

<div class="flex items-center justify-center bg-gray-100 fixed left-0 right-0 top-16 bottom-14 px-4">
    <div class="w-full max-w-md">
        <Card size="xl" class="p-4 sm:p-6 text-center text-gray-600">
            <div class="mb-4 flex justify-center text-gray-400">
                <Icon name="adjustments-horizontal" class="w-10 h-10" />
            </div>
            <h5 class="mb-2 text-xl font-medium text-gray-900">{i18n.t('common.admin_local_only.title')}</h5>
            <p class="mb-6 text-sm">{i18n.t('common.admin_local_only.description')}</p>
            <Button href="/" class="w-full" color="blue">{i18n.t('common.admin_local_only.home')}</Button>
        </Card>
    </div>
</div>
