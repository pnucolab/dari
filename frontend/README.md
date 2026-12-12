# DARI web UI (static SPA)

SvelteKit + Tailwind CSS, built with `@sveltejs/adapter-static` into a **static single page app**
(`ssr = false`, fallback page `index.html`). There is no Node at runtime: Caddy serves `build/` and
proxies `/api/*`, `/oauth/*` and `/.well-known/*` to the `dari` service.

- API client: `src/lib/api.js` (`get/post/put/patch/del`, same origin, session cookie, `X-DARI-CSRF: 1`).
- Auth/guards: the root `src/routes/+layout.js` loads `/api/brand` and `/api/me` and redirects
  (`/init` when the site name is not configured yet, `/login` without a session); `admin/+layout.js`
  requires `is_staff`.
- i18n: `sveltekit-i18n` (`src/lib/translations.js`, `src/lib/locales/<namespace>/{ko,en}.json`),
  the language is kept in the `lang` cookie.
- Login flow for OIDC: `/login?next=`, `/mfa?next=` (only `/oauth/authorize...` is ever followed),
  `/consent?<authorize query>`; admin UI for OAuth clients at `/admin/oauth`.

```bash
pnpm install
pnpm run dev      # dev server, proxies /api, /oauth, /.well-known to $DARI_API_URL (default http://localhost:8080)
pnpm run build    # -> build/ (index.html, _app/, ...) and build/csp-script-hashes.txt
pnpm run check    # svelte-check
```

The SPA fallback page starts the app with one inline `<script>` that changes with every build.
`scripts/csp-hash.mjs` (run by `pnpm run build`) writes its sha256 source expression to
`build/csp-script-hashes.txt`; add it to the `script-src` of the Content-Security-Policy
(`script-src 'self' 'sha256-...'`).

The image build runs `pnpm install --frozen-lockfile && pnpm run build` here and copies `build/` into Caddy.
