// Validates internal links in the documentation.
//
// Checks every /docs/... link and #anchor in content/docs/**/*.mdx, plus the
// URLs in lib/navigation.ts, against the pages and headings that exist.
// Also checks that every page listed in a meta.json exists. Exits non-zero
// on any broken link.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const app = join(dirname(fileURLToPath(import.meta.url)), '..');
const contentRoot = join(app, 'content', 'docs');

function walk(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}

const files = walk(contentRoot);
const mdx = files.filter((file) => file.endsWith('.mdx'));

/** Fumadocs-style slug for a heading. */
function slugify(text) {
  return text
    .toLowerCase()
    .replace(/`/g, '')
    .replace(/<[^>]+>/g, '')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .trim()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-');
}

function urlFor(file) {
  const rel = relative(contentRoot, file).split(sep).join('/').replace(/\.mdx$/, '');
  const path = rel === 'index' ? '' : rel.replace(/\/index$/, '');
  return path ? `/docs/${path}` : '/docs';
}

const pages = new Map();
for (const file of mdx) {
  const source = readFileSync(file, 'utf8');
  const anchors = new Set();
  let inFence = false;
  for (const line of source.split('\n')) {
    if (/^\s*```/.test(line)) inFence = !inFence;
    if (inFence) continue;
    const heading = /^#{1,6}\s+(.+?)\s*$/.exec(line);
    if (heading) anchors.add(slugify(heading[1]));
    for (const match of line.matchAll(/operationId="([^"]+)"/g)) anchors.add(match[1]);
  }
  pages.set(urlFor(file), { file, anchors, source });
}

// Operation anchors rendered by <ApiReference> come from the OpenAPI files.
const opIds = { gateway: new Set(), 'control-plane': new Set() };
for (const [name, set] of Object.entries(opIds)) {
  const spec = readFileSync(join(app, 'openapi', `${name}.openapi.yaml`), 'utf8');
  for (const match of spec.matchAll(/operationId:\s*(\S+)/g)) set.add(match[1]);
}
for (const [url, page] of pages) {
  for (const match of page.source.matchAll(/<ApiReference\s+spec="([^"]+)"/g)) {
    for (const id of opIds[match[1]] ?? []) page.anchors.add(id);
  }
  pages.set(url, page);
}

const errors = [];

function check(link, from) {
  const [path, anchor] = link.split('#');
  const target = path === '' ? from : path.replace(/\/$/, '') || '/';
  if (target === '/') return;
  const page = pages.get(target);
  if (!page) {
    errors.push(`${from}: missing page ${link}`);
    return;
  }
  if (anchor && !page.anchors.has(anchor)) {
    errors.push(`${from}: missing anchor ${link}`);
  }
}

for (const [url, page] of pages) {
  let inFence = false;
  for (const line of page.source.split('\n')) {
    if (/^\s*```/.test(line)) inFence = !inFence;
    if (inFence) continue;
    for (const match of line.matchAll(/\]\((\/docs[^)\s]*|#[^)\s]+)\)/g)) check(match[1], url);
    for (const match of line.matchAll(/href=["'](\/docs[^"']*|#[^"']+)["']/g)) check(match[1], url);
    for (const match of line.matchAll(/base="(\/docs[^"]*)"/g)) check(match[1], url);
  }
}

// Navigation and home page links.
for (const source of ['lib/navigation.ts', 'app/(home)/page.tsx', 'components/home/hero-visual.tsx']) {
  const text = readFileSync(join(app, source), 'utf8');
  for (const match of text.matchAll(/['"`](\/docs[^'"`\s]*)['"`]/g)) check(match[1], source);
}

// meta.json entries must exist.
for (const meta of files.filter((file) => file.endsWith('meta.json'))) {
  const dir = dirname(meta);
  const { pages: entries = [] } = JSON.parse(readFileSync(meta, 'utf8'));
  for (const entry of entries) {
    if (entry.startsWith('---') || entry.startsWith('...') || entry.startsWith('[')) continue;
    if (!existsSync(join(dir, `${entry}.mdx`)) && !existsSync(join(dir, entry))) {
      errors.push(`${relative(app, meta)}: listed page "${entry}" does not exist`);
    }
  }
}

if (errors.length) {
  console.error(`[check-links] ${errors.length} broken link(s):`);
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}
console.log(`[check-links] ${pages.size} pages, all internal links and anchors resolve.`);
