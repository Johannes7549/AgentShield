import defaultMdxComponents from 'fumadocs-ui/mdx';
import { Accordion, Accordions } from 'fumadocs-ui/components/accordion';
import { File, Files, Folder } from 'fumadocs-ui/components/files';
import { Step, Steps } from 'fumadocs-ui/components/steps';
import { Tab, Tabs } from 'fumadocs-ui/components/tabs';
import { TypeTable } from 'fumadocs-ui/components/type-table';
import type { MDXComponents } from 'mdx/types';
import { ApiIndex, ApiOperation, ApiReference } from './api/api-operation';
import { Badge, Guarantees, Source, Sources } from './content';
import { SystemDiagram } from './diagrams/system-diagram';
import { PolicyPlayground } from './interactive/policy-playground';
import { RequestLifecycle } from './interactive/request-lifecycle';
import { SecurityScenarios } from './interactive/security-scenarios';
import { Mermaid } from './mermaid';

export function getMDXComponents(components?: MDXComponents) {
  return {
    ...defaultMdxComponents,
    Accordion,
    Accordions,
    ApiIndex,
    ApiOperation,
    ApiReference,
    Badge,
    File,
    Files,
    Folder,
    Guarantees,
    Mermaid,
    PolicyPlayground,
    RequestLifecycle,
    SecurityScenarios,
    Source,
    Sources,
    Step,
    Steps,
    SystemDiagram,
    Tab,
    Tabs,
    TypeTable,
    ...components,
  } satisfies MDXComponents;
}

export const useMDXComponents = getMDXComponents;

declare global {
  type MDXProvidedComponents = ReturnType<typeof getMDXComponents>;
}
