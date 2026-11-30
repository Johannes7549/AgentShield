# TypeScript SDK

Status: implemented.

`@agentshield/sdk` signs the exact bytes it sends to the gateway. The signing input matches `runtime/identity` and the Python SDK, including the locked test vector. The seed stays in the caller process.

`callTool` calls `execute` only when the outcome is `allow`. `deny` and `require_approval` throw. `execute` accepts an approval id after a human has approved that decision. The client has no local tool runner.

The gateway runs `sample.echo` and, when `GATEWAY_TOOLS_CONFIG` enables it, `http.request`. A tool with no adapter returns HTTP 501.

## Install

```powershell
npm ci
npm pack --workspace @agentshield/sdk
```

`npm pack` builds `dist/` (ESM and type declarations) and writes `agentshield-sdk-0.1.0.tgz`. Install that file in another project with `npm install <path to tgz>` and `import { Client } from "@agentshield/sdk"`. `npm run build --workspace @agentshield/sdk` builds `dist/` without packing.
