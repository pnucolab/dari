// SvelteKit's SPA fallback page (build/index.html) starts the app with one inline <script>
// whose text changes with every build (version, variable name). A CSP of `script-src 'self'`
// blocks it, so this writes its sha256 source expression(s) to build/csp-script-hashes.txt
// (e.g. `'sha256-abc...='`), for the web server to add to `script-src`.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const html = readFileSync(new URL('../build/index.html', import.meta.url), 'utf8');
const hashes = [];
for (const match of html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)) {
	const digest = createHash('sha256').update(match[1], 'utf8').digest('base64');
	hashes.push(`'sha256-${digest}'`);
}
if (hashes.length === 0) {
	console.error('csp-hash: no inline <script> found in build/index.html');
	process.exit(1);
}
writeFileSync(new URL('../build/csp-script-hashes.txt', import.meta.url), hashes.join(' ') + '\n');
console.log(`csp-hash: ${hashes.join(' ')}`);
