import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';
import tailwindcss from '@tailwindcss/vite';
import { mdsvex } from 'mdsvex';
import { defineConfig } from 'vite';

// `pnpm run dev`: the API, OIDC endpoints and discovery document come from a running `dari serve`
const api = process.env.DARI_API_URL || 'http://localhost:8080';

export default defineConfig({
	server: {
		proxy: {
			'/api': api,
			'/oauth': api,
			'/.well-known': api,
		},
	},
	plugins: [
		tailwindcss(),
		sveltekit({
			preprocess: [
				vitePreprocess(),
				mdsvex({ extensions: ['.svx', '.md'] }),
			],
			extensions: ['.svelte', '.svx', '.md'],
			// static SPA: every route is served by the fallback page (Caddy: try_files {path} /index.html)
			adapter: adapter({ fallback: 'index.html', pages: 'build', assets: 'build', precompress: false, strict: false }),
		})
	]
});
