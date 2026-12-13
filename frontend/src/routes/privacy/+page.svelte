<script>
  import { Button } from '#lib/components/ui/index.js';
  import { get } from '#lib/translations.js';

  const i18n = get();
</script>

<main class="p-10">
  <h1>{i18n.t('common.consent.title')}</h1>

  <p>{i18n.t('common.consent.content_1')}</p>

  <ul>
    <li>
      {i18n.t('common.consent.content_2')}
      <ul class="mt-1 mb-2">
        <li>{i18n.t('common.consent.content_3')}</li>
        <li>{i18n.t('common.consent.content_4')}</li>
      </ul>
    </li>
    <li>
      {i18n.t('common.consent.content_5')}
      <ul class="mt-1 mb-2">
        <li>{i18n.t('common.consent.content_6')}</li>
      </ul>
    </li>
  </ul>

  <p>{i18n.t('common.consent.content_7')}</p>

  <Button onclick={() => history.back()} class="mt-10" size="lg" color="blue">{i18n.t('common.back')}</Button>
</main>
