/**
 * Build-time reader for the OpenAPI contracts in openapi/ (a synced copy of
 * docs/api in the repository). Only operations present in those files can be
 * rendered, so the reference cannot list an endpoint the contract lacks.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parse } from 'yaml';

export type SpecName = 'gateway' | 'control-plane';

export interface Schema {
  $ref?: string;
  type?: string | string[];
  format?: string;
  description?: string;
  enum?: unknown[];
  const?: unknown;
  pattern?: string;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  nullable?: boolean;
  default?: unknown;
  required?: string[];
  properties?: Record<string, Schema>;
  additionalProperties?: boolean | Schema;
  items?: Schema;
  oneOf?: Schema[];
  anyOf?: Schema[];
  allOf?: Schema[];
}

export interface Parameter {
  name: string;
  in: 'header' | 'path' | 'query' | 'cookie';
  required?: boolean;
  description?: string;
  schema?: Schema;
}

export interface Response {
  status: string;
  description: string;
  schema?: Schema;
  contentType?: string;
}

export interface Operation {
  spec: SpecName;
  method: string;
  path: string;
  operationId: string;
  summary: string;
  description: string;
  tags: string[];
  security: string[];
  parameters: Parameter[];
  requestBody?: { required: boolean; schema?: Schema };
  responses: Response[];
  /** The contract reserves the route, but the service does not register it. */
  reserved: boolean;
  server: string;
}

interface RawSpec {
  info: { title: string; version: string; description?: string };
  servers?: { url: string }[];
  paths: Record<string, Record<string, RawOperation>>;
  components?: {
    schemas?: Record<string, Schema>;
    parameters?: Record<string, Parameter>;
    responses?: Record<string, { description: string; content?: Record<string, { schema?: Schema }> }>;
    securitySchemes?: Record<string, { type: string; description?: string; name?: string; in?: string; scheme?: string }>;
  };
}

interface RawOperation {
  operationId: string;
  summary?: string;
  description?: string;
  tags?: string[];
  security?: Record<string, string[]>[];
  parameters?: (Parameter | { $ref: string })[];
  requestBody?: { required?: boolean; content?: Record<string, { schema?: Schema }> };
  responses?: Record<string, { $ref?: string; description?: string; content?: Record<string, { schema?: Schema }> }>;
}

const FILES: Record<SpecName, string> = {
  gateway: 'gateway.openapi.yaml',
  'control-plane': 'control-plane.openapi.yaml',
};

const cache = new Map<SpecName, RawSpec>();

export function loadSpec(name: SpecName): RawSpec {
  const cached = cache.get(name);
  if (cached) return cached;
  const raw = parse(readFileSync(join(process.cwd(), 'openapi', FILES[name]), 'utf8')) as RawSpec;
  cache.set(name, raw);
  return raw;
}

function refName(ref: string): string {
  return ref.split('/').pop() ?? ref;
}

export function resolveSchema(name: SpecName, schema: Schema | undefined): Schema | undefined {
  if (!schema?.$ref) return schema;
  const target = loadSpec(name).components?.schemas?.[refName(schema.$ref)];
  return target ? { ...target, description: schema.description ?? target.description } : schema;
}

function resolveParameter(name: SpecName, parameter: Parameter | { $ref: string }): Parameter {
  if ('$ref' in parameter) {
    const target = loadSpec(name).components?.parameters?.[refName(parameter.$ref)];
    if (!target) throw new Error(`OpenAPI parameter ${parameter.$ref} not found in ${name}`);
    return target;
  }
  return parameter;
}

const METHODS = ['get', 'post', 'put', 'patch', 'delete'];

export function listOperations(name: SpecName): Operation[] {
  const spec = loadSpec(name);
  const server = spec.servers?.[0]?.url ?? '';
  const operations: Operation[] = [];
  for (const [path, item] of Object.entries(spec.paths)) {
    for (const method of METHODS) {
      const raw = item[method];
      if (!raw) continue;
      const description = raw.description?.trim() ?? '';
      const responses: Response[] = Object.entries(raw.responses ?? {}).map(([status, value]) => {
        const resolved = value.$ref ? spec.components?.responses?.[refName(value.$ref)] : value;
        const contentType = resolved?.content ? Object.keys(resolved.content)[0] : undefined;
        return {
          status,
          description: resolved?.description ?? '',
          schema: contentType ? resolved?.content?.[contentType]?.schema : undefined,
          contentType,
        };
      });
      const bodyType = raw.requestBody?.content ? Object.keys(raw.requestBody.content)[0] : undefined;
      operations.push({
        spec: name,
        method: method.toUpperCase(),
        path,
        operationId: raw.operationId,
        summary: raw.summary ?? raw.operationId,
        // "Implemented." is contract-status bookkeeping in the source files.
        description: description.replace(/^Implemented\.\s*/, ''),
        tags: raw.tags ?? [],
        security: (raw.security ?? []).flatMap((entry) => Object.keys(entry)),
        parameters: (raw.parameters ?? []).map((parameter) => resolveParameter(name, parameter)),
        requestBody: raw.requestBody
          ? { required: raw.requestBody.required ?? false, schema: bodyType ? raw.requestBody.content?.[bodyType]?.schema : undefined }
          : undefined,
        responses,
        reserved: /^not implemented/i.test(description),
        server,
      });
    }
  }
  return operations;
}

export function getOperation(name: SpecName, operationId: string): Operation {
  const operation = listOperations(name).find((item) => item.operationId === operationId);
  if (!operation) throw new Error(`OpenAPI operation ${operationId} not found in ${name}`);
  return operation;
}

const SAMPLE_UUIDS = [
  '3f2b8c1e-6a4d-4f7e-9b21-5c8d0e7a4b13',
  '9a7e5d2c-1b3f-4c6a-8e0d-2f4b6a8c0e1d',
  'c4d6e8f0-2a4c-4e6a-8c0e-1a3c5e7a9b2d',
];

/** A deterministic example value that satisfies the schema's shape. */
export function exampleFor(name: SpecName, input: Schema | undefined, depth = 0, key = ''): unknown {
  const schema = resolveSchema(name, input);
  if (!schema || depth > 6) return null;
  if (schema.const !== undefined) return schema.const;
  if (schema.enum?.length) return schema.enum[0];
  if (schema.default !== undefined) return schema.default;
  const variants = schema.oneOf ?? schema.anyOf;
  if (variants?.length) return exampleFor(name, variants[0], depth + 1, key);
  const type = Array.isArray(schema.type) ? schema.type.find((t) => t !== 'null') : schema.type;
  if (type === 'object' || schema.properties) {
    const out: Record<string, unknown> = {};
    for (const [prop, child] of Object.entries(schema.properties ?? {})) {
      out[prop] = exampleFor(name, child, depth + 1, prop);
    }
    return out;
  }
  if (type === 'array') return [exampleFor(name, schema.items, depth + 1, key)];
  if (type === 'integer' || type === 'number') return schema.minimum ?? 1;
  if (type === 'boolean') return false;
  if (type === 'string') {
    if (schema.format === 'uuid') return SAMPLE_UUIDS[key.length % SAMPLE_UUIDS.length];
    if (schema.format === 'date-time') return '2026-11-30T12:00:00Z';
    if (schema.format === 'email') return 'owner@example.com';
    if (schema.pattern === '^[0-9a-f]{64}$') return 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    if (key.includes('hash')) return 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    return key ? `<${key}>` : 'string';
  }
  return null;
}

export function typeLabel(name: SpecName, input: Schema | undefined): string {
  const schema = input?.$ref ? { ...resolveSchema(name, input), ref: refName(input.$ref) } : input;
  if (!schema) return 'any';
  const ref = 'ref' in schema ? (schema as { ref: string }).ref : undefined;
  if (schema.const !== undefined) return `"${String(schema.const)}"`;
  const type = Array.isArray(schema.type) ? schema.type.join(' | ') : schema.type;
  if (type === 'array') return `${typeLabel(name, schema.items)}[]`;
  let label = type ?? (schema.properties ? 'object' : 'any');
  if (schema.format) label += ` (${schema.format})`;
  if (ref && label === 'object') label = ref;
  if (schema.nullable) label += ' | null';
  return label;
}

export function securityLabel(scheme: string): { label: string; detail: string } {
  if (scheme === 'agentSignature') {
    return { label: 'Agent signature', detail: 'Ed25519 signature headers. See Request Signing.' };
  }
  if (scheme === 'humanSession') {
    return { label: 'Bearer session', detail: 'Authorization: Bearer <token> from POST /api/v1/sessions.' };
  }
  return { label: scheme, detail: '' };
}
