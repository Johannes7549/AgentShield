# AgentShield documentation

The documentation site for AgentShield, built with Next.js (App Router), Fumadocs, MDX, and Tailwind CSS.

This app is deliberately **not** a workspace of the root `package.json`. It has its own lockfile so its dependencies cannot affect the services, and it can be deployed on its own.

## Commands

```bash
npm install
npm run dev           # http://localhost:3002
npm run build         # production build (syncs OpenAPI first)
npm run start         # serve the build on :3002
npm run types:check   # route types + tsc
npm run lint          # eslint
npm run check:links   # internal links, anchors, meta.json entries
npm run sync:openapi  # copy docs/api/*.openapi.yaml into openapi/
```

## Layout

```text
app/                    routes: home, /docs, search API, OG images, sitemap, robots
components/
  api/                  OpenAPI renderer (ApiReference, ApiOperation, ApiIndex)
  diagrams/             SVG system architecture diagram
  home/                 home page sections and footer
  interactive/          policy playground, request lifecycle, security scenarios
  mermaid.tsx           theme-aware Mermaid renderer
  content.tsx           Source, Sources, Badge, Guarantees
  feedback.tsx          page feedback (opens a prefilled GitHub issue)
  reading-progress.tsx
content/docs/           MDX pages; each folder's meta.json orders the sidebar
lib/
  navigation.ts         header, home, and footer links (single source)
  openapi.ts            build-time OpenAPI reader
  policy-sim.ts         browser port of the policy evaluator for the playground
  shared.ts             site name, repository, origin
openapi/                synced copy of docs/api/*.openapi.yaml
scripts/                sync-openapi.mjs, check-links.mjs
```

## Writing pages

- Document only behavior that exists in the repository. Link the implementing files with `<Sources paths={[...]} />`.
- API endpoints come from the OpenAPI contracts. Change `docs/api/*.openapi.yaml`, not the renderer, and run `npm run sync:openapi`.
- Run `npm run build` and `npm run check:links` before submitting.

## Deployment

The site needs only Node.js 22+. Set `NEXT_PUBLIC_SITE_URL` to the public origin (for example `https://docs.example.com`) to emit canonical URLs and a populated sitemap. On Vercel, the production hostname is used automatically when the variable is unset.

- **Vercel:** import the repository and set the project root directory to `apps/docs`. No other configuration is required.
- **Any Node host:** `npm ci && npm run build && npm run start`.

The committed `openapi/` copy lets the app build without the rest of the monorepo.
