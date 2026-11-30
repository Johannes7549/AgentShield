# Python SDK

Status: implemented.

`agentshield_sdk` signs the exact bytes it sends to the gateway:

```text
<unix-seconds>.<nonce>.<lowercase-hex sha256 of the raw request body>
```

The private seed stays in the caller process. `call_tool` calls `execute` only when the gateway outcome is `allow`. `deny` and `require_approval` stop. `execute` accepts an approval id after a human has approved that decision. The client has no method that runs a tool locally.

```powershell
python -m pip install cryptography
$env:PYTHONPATH = "sdk/python"
```

The gateway runs `sample.echo` and, when `GATEWAY_TOOLS_CONFIG` enables it, `http.request`. A tool with no adapter returns HTTP 501.

## Framework tools

`agentshield_sdk.tools` holds what the LangChain and CrewAI integrations share. A `ToolSpec` names the tool the model sees and the gateway tool, operation, and resource it maps to. `invoke(client, spec, arguments)` authorizes and executes through the gateway and returns a JSON string for the model, for every outcome. Set `approval_timeout` to wait for a person to approve a held call.

