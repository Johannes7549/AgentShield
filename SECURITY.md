# Security policy

AgentShield is a security control. A defect that lets a tool call run without a recorded decision, or makes a failure look like an allow, is a vulnerability even when the happy-path tests pass.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub:

**[Report a vulnerability](https://github.com/Johannes7549/AgentShield/security/advisories/new)** (Security tab → Advisories → Report a vulnerability)

Do not open a public issue, discussion, or pull request with the details.

Please include:

- the affected component (gateway, control plane, dashboard, intelligence engine, event relay, SDK, integration, or manifests) and the commit or version;
- the impact: what an attacker can do that they should not be able to;
- reproduction steps, preferably against a local deployment with the development defaults;
- any configuration, role, or network position the issue requires.

Give the maintainers reasonable time to release a fix before disclosing publicly. Test only against deployments you own.

## Supported versions

Fixes are made on `main` and released as new `v*.*.*` tags. Released images are signed; see `infrastructure/kubernetes/README.md` for verification.

## Scope

Especially valuable reports include:

- any path where an error, timeout, or unusual input results in `allow`, or a tool runs without a recorded decision;
- bypasses of signature verification, nonce reservation, or the 60-second timestamp window;
- executing a decision twice, with different arguments than were authorized, or reusing an approval;
- an agent approving its own action, or a role approving what it should not;
- access across organizations;
- escaping the `http.request` host allow-list or its address checks after DNS resolution;
- exposure of tool credentials to agents, or of secrets in logs, errors, or stored records;
- undetectable modification of the audit chain or evidence bundles by a non-owner role;
- privilege escalation between control plane roles.

Out of scope:

- the development credentials in `docker-compose.yml` and `.env.example`, which are intentionally weak, local, and documented;
- findings that require the database schema owner or a superuser, which `docs/SECURITY_MODEL.md` treats as trusted;
- prompt injection that content analysis does not flag. Detection is advisory and documented as incomplete; propose rule improvements as ordinary issues;
- dependency findings without a demonstrated impact on AgentShield.

The security model, its guarantees, and its stated limits are in `docs/SECURITY_MODEL.md`.
