// Copies the repository's OpenAPI contracts into this app.
//
// docs/api/*.openapi.yaml is the source of truth. The docs app keeps a
// committed copy in openapi/ so it can be built and deployed on its own,
// for example with apps/docs as the project root. When the monorepo is
// present, this script refreshes that copy so the rendered API reference
// never drifts from the contract.
import { copyFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const app = join(here, '..');
const source = join(app, '..', '..', 'docs', 'api');
const target = join(app, 'openapi');
const files = ['gateway.openapi.yaml', 'control-plane.openapi.yaml'];

if (!existsSync(source)) {
  console.log('[sync-openapi] docs/api not found. Using the committed copy in openapi/.');
  process.exit(0);
}

mkdirSync(target, { recursive: true });
let changed = 0;
for (const file of files) {
  const from = join(source, file);
  const to = join(target, file);
  if (!existsSync(from)) {
    console.error(`[sync-openapi] missing ${from}`);
    process.exit(1);
  }
  const same = existsSync(to) && readFileSync(from).equals(readFileSync(to));
  if (!same) {
    copyFileSync(from, to);
    changed += 1;
  }
}
console.log(`[sync-openapi] ${changed === 0 ? 'up to date' : `updated ${changed} file(s)`}`);
