import { ServerCodeBlock } from 'fumadocs-ui/components/codeblock.rsc';
import { Tab, Tabs } from 'fumadocs-ui/components/tabs';
import { KeyRound, Lock, ShieldOff } from 'lucide-react';
import {
  exampleFor,
  getOperation,
  listOperations,
  resolveSchema,
  securityLabel,
  typeLabel,
  type Operation,
  type Schema,
  type SpecName,
} from '@/lib/openapi';
import { cn } from '@/lib/cn';

const METHOD_STYLE: Record<string, string> = {
  GET: 'bg-signal-info/12 text-signal-info border-signal-info/30',
  POST: 'bg-signal-allow/12 text-signal-allow border-signal-allow/30',
  PUT: 'bg-signal-warn/12 text-signal-warn border-signal-warn/30',
  PATCH: 'bg-signal-warn/12 text-signal-warn border-signal-warn/30',
  DELETE: 'bg-signal-deny/12 text-signal-deny border-signal-deny/30',
};

export function MethodBadge({ method }: { method: string }) {
  return (
    <span className={cn('inline-flex min-w-14 justify-center rounded-md border px-1.5 py-0.5 font-mono text-[11px] font-bold', METHOD_STYLE[method])}>
      {method}
    </span>
  );
}

/** Renders `code` spans and paragraphs from OpenAPI description text. */
function Prose({ text, className }: { text: string; className?: string }) {
  const paragraphs = text
    .split(/\n\s*\n/)
    .map((p) => p.replace(/\s*\n\s*/g, ' ').trim())
    .filter(Boolean);
  return (
    <div className={cn('space-y-2 text-sm leading-relaxed text-fd-muted-foreground', className)}>
      {paragraphs.map((paragraph, i) => (
        <p key={i}>
          {paragraph.split(/(`[^`]+`)/g).map((part, j) =>
            part.startsWith('`') && part.endsWith('`') ? (
              <code key={j} className="rounded border bg-fd-muted px-1 py-px font-mono text-[0.85em] text-fd-foreground">
                {part.slice(1, -1)}
              </code>
            ) : (
              <span key={j}>{part}</span>
            ),
          )}
        </p>
      ))}
    </div>
  );
}

function constraints(schema: Schema): string[] {
  const out: string[] = [];
  if (schema.enum?.length) out.push(`one of ${schema.enum.map((v) => `\`${String(v)}\``).join(', ')}`);
  if (schema.pattern) out.push(`pattern \`${schema.pattern}\``);
  if (schema.minLength !== undefined) out.push(`min length ${schema.minLength}`);
  if (schema.maxLength !== undefined) out.push(`max length ${schema.maxLength}`);
  if (schema.minimum !== undefined) out.push(`min ${schema.minimum}`);
  if (schema.maximum !== undefined) out.push(`max ${schema.maximum}`);
  if (schema.additionalProperties === false && schema.properties) out.push('unknown fields rejected');
  return out;
}

function SchemaFields({ spec, schema, depth = 0 }: { spec: SpecName; schema: Schema | undefined; depth?: number }) {
  const resolved = resolveSchema(spec, schema);
  if (!resolved) return null;
  const target = resolved.type === 'array' ? resolveSchema(spec, resolved.items) : resolved;
  const properties = target?.properties;
  if (!properties || depth > 4) {
    return target?.description ? <Prose text={target.description} className="text-xs" /> : null;
  }
  const required = new Set(target?.required ?? []);
  return (
    <ul className={cn('divide-y rounded-lg border', depth > 0 && 'mt-2 bg-fd-background/60')}>
      {Object.entries(properties).map(([name, child]) => {
        const childResolved = resolveSchema(spec, child);
        const nested =
          childResolved &&
          (childResolved.properties ||
            (childResolved.type === 'array' && resolveSchema(spec, childResolved.items)?.properties));
        const notes = childResolved ? constraints(childResolved) : [];
        return (
          <li key={name} className="px-3 py-2.5">
            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
              <code className="font-mono text-[13px] font-semibold text-fd-foreground">{name}</code>
              <span className="font-mono text-[11px] text-fd-muted-foreground">{typeLabel(spec, child)}</span>
              {required.has(name) ? (
                <span className="text-[10px] font-semibold uppercase tracking-wide text-signal-warn">required</span>
              ) : null}
            </div>
            {childResolved?.description ? <Prose text={childResolved.description} className="mt-1 text-xs" /> : null}
            {notes.length ? <Prose text={notes.join(' · ')} className="mt-1 text-[11px]" /> : null}
            {nested ? (
              <details className="group mt-1">
                <summary className="cursor-pointer text-xs text-fd-primary select-none">Show child fields</summary>
                <SchemaFields spec={spec} schema={child} depth={depth + 1} />
              </details>
            ) : null}
          </li>
        );
      })}
    </ul>
  );
}

function curlFor(operation: Operation): string {
  const url = `${operation.server}${operation.path.replace(/\{(\w+)\}/g, (_, p: string) => `$${p.replace(/([A-Z])/g, '_$1').toUpperCase()}`)}`;
  const lines = [`curl -X ${operation.method} "${url}"`];
  if (operation.security.includes('humanSession')) lines.push(`  -H "Authorization: Bearer $AGENTSHIELD_TOKEN"`);
  if (operation.security.includes('agentSignature')) {
    lines.push(
      `  -H "X-AgentShield-Agent-Id: $AGENT_ID"`,
      `  -H "X-AgentShield-Timestamp: $TIMESTAMP"`,
      `  -H "X-AgentShield-Nonce: $NONCE"`,
      `  -H "X-AgentShield-Signature: $SIGNATURE"`,
    );
  }
  if (operation.requestBody?.schema) {
    lines.push(`  -H "Content-Type: application/json"`);
    lines.push(`  --data-binary @body.json`);
  }
  return lines.join(' \\\n');
}

function statusTone(status: string): string {
  if (status.startsWith('2')) return 'text-signal-allow';
  if (status.startsWith('4')) return 'text-signal-warn';
  if (status.startsWith('5')) return 'text-signal-deny';
  return 'text-fd-muted-foreground';
}

export async function ApiOperation({ spec, operationId, id }: { spec: SpecName; operationId: string; id?: string }) {
  const operation = getOperation(spec, operationId);
  const body = operation.requestBody?.schema ? JSON.stringify(exampleFor(spec, operation.requestBody.schema), null, 2) : undefined;
  const successes = operation.responses.filter((r) => r.schema && r.status.startsWith('2'));

  return (
    <section id={id ?? operation.operationId} className="not-prose my-6 scroll-mt-24 overflow-hidden rounded-xl border bg-fd-card">
      <header className="space-y-2 border-b px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <MethodBadge method={operation.method} />
          <code className="font-mono text-sm font-semibold break-all">{operation.path}</code>
          {operation.reserved ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-fd-border bg-fd-muted px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-fd-muted-foreground">
              <ShieldOff className="size-3" aria-hidden /> Reserved · not registered
            </span>
          ) : null}
        </div>
        <p className="text-sm font-medium">{operation.summary}</p>
        <div className="flex flex-wrap gap-2 text-xs text-fd-muted-foreground">
          {operation.security.length === 0 ? (
            <span className="inline-flex items-center gap-1">
              <Lock className="size-3" aria-hidden /> No authentication
            </span>
          ) : (
            operation.security.map((scheme) => {
              const { label, detail } = securityLabel(scheme);
              return (
                <span key={scheme} className="inline-flex items-center gap-1" title={detail}>
                  <KeyRound className="size-3 text-fd-primary" aria-hidden /> {label}
                </span>
              );
            })
          )}
          <span className="font-mono">operationId: {operation.operationId}</span>
        </div>
      </header>

      <div className="space-y-5 p-4">
        {operation.description ? <Prose text={operation.description} /> : null}

        {operation.parameters.length ? (
          <div>
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-fd-muted-foreground">Parameters</h4>
            <ul className="divide-y rounded-lg border">
              {operation.parameters.map((parameter) => (
                <li key={`${parameter.in}-${parameter.name}`} className="px-3 py-2.5">
                  <div className="flex flex-wrap items-baseline gap-x-2">
                    <code className="font-mono text-[13px] font-semibold">{parameter.name}</code>
                    <span className="text-[11px] text-fd-muted-foreground">
                      {parameter.in} · {typeLabel(spec, parameter.schema)}
                    </span>
                    {parameter.required ? (
                      <span className="text-[10px] font-semibold uppercase tracking-wide text-signal-warn">required</span>
                    ) : null}
                  </div>
                  {parameter.description || parameter.schema?.description ? (
                    <Prose text={(parameter.description ?? parameter.schema?.description) as string} className="mt-1 text-xs" />
                  ) : null}
                  {parameter.schema ? <Prose text={constraints(parameter.schema).join(' · ')} className="mt-1 text-[11px]" /> : null}
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        {operation.requestBody?.schema ? (
          <div>
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-fd-muted-foreground">
              Request body {operation.requestBody.required ? '· required' : ''}
            </h4>
            <SchemaFields spec={spec} schema={operation.requestBody.schema} />
          </div>
        ) : null}

        <div>
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-fd-muted-foreground">Responses</h4>
          <ul className="divide-y rounded-lg border">
            {operation.responses.map((response) => (
              <li key={response.status} className="px-3 py-2.5">
                <div className="flex flex-wrap items-baseline gap-x-2">
                  <code className={cn('font-mono text-[13px] font-bold', statusTone(response.status))}>{response.status}</code>
                  <span className="text-xs text-fd-muted-foreground">{response.schema ? typeLabel(spec, response.schema) : 'no body'}</span>
                </div>
                {response.description ? <Prose text={response.description} className="mt-1 text-xs" /> : null}
              </li>
            ))}
          </ul>
        </div>

        <Tabs items={['Request', ...(body ? ['Body'] : []), ...(successes.length ? ['Response'] : [])]}>
          <Tab value="Request">
            <ServerCodeBlock lang="bash" code={curlFor(operation)} />
          </Tab>
          {body ? (
            <Tab value="Body">
              <ServerCodeBlock lang="json" code={body} />
            </Tab>
          ) : null}
          {successes.length ? (
            <Tab value="Response">
              <ServerCodeBlock lang="json" code={JSON.stringify(exampleFor(spec, successes[0].schema), null, 2)} />
            </Tab>
          ) : null}
        </Tabs>
        <p className="text-[11px] text-fd-muted-foreground">
          Examples are generated from the schema. Values are placeholders.
          {operation.security.includes('agentSignature')
            ? ' Signed requests must be produced by an SDK or an implementation of the signing input; curl alone cannot sign.'
            : ''}
        </p>
      </div>
    </section>
  );
}

export async function ApiReference({ spec, tags, exclude }: { spec: SpecName; tags?: string[]; exclude?: string[] }) {
  const operations = listOperations(spec).filter(
    (operation) =>
      (!tags || operation.tags.some((tag) => tags.includes(tag))) && !(exclude ?? []).includes(operation.operationId),
  );
  return (
    <div>
      {operations.map((operation) => (
        <ApiOperation key={operation.operationId} spec={spec} operationId={operation.operationId} />
      ))}
    </div>
  );
}

/** Compact table of every operation, linking to rendered sections. */
export function ApiIndex({ spec, base }: { spec: SpecName; base: string }) {
  const operations = listOperations(spec);
  return (
    <div className="not-prose my-4 overflow-x-auto rounded-xl border">
      <table className="w-full text-sm">
        <thead className="bg-fd-muted/60 text-left text-xs text-fd-muted-foreground">
          <tr>
            <th className="px-3 py-2 font-medium">Method</th>
            <th className="px-3 py-2 font-medium">Path</th>
            <th className="px-3 py-2 font-medium">Summary</th>
          </tr>
        </thead>
        <tbody className="divide-y">
          {operations.map((operation) => (
            <tr key={operation.operationId}>
              <td className="px-3 py-2">
                <MethodBadge method={operation.method} />
              </td>
              <td className="px-3 py-2 font-mono text-xs">
                <a href={`${base}#${operation.operationId}`} className="hover:text-fd-primary hover:underline">
                  {operation.path}
                </a>
              </td>
              <td className="px-3 py-2 text-fd-muted-foreground">
                {operation.summary}
                {operation.reserved ? <span className="ml-1 text-[11px] italic">(reserved)</span> : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
