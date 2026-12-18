# AgentShield

### Trust Before Execution

AgentShield is a security workspace for the open agentic web.
It demonstrates how intelligent agents can inspect trust boundaries,
authorize actions, protect sensitive information, verify resource
integrity, and produce tamper-evident execution records.

## Live Demonstration

- AgentShield: https://agentshield-prajwal.pages.dev
- ServiceDesk: https://servicedesk-prajwal.pages.dev

No API key is required for the local security workspace or
the locally trained intent classification model.

## The Problem

As AI agents communicate with independent websites and execute
actions, they need reliable mechanisms for determining which
destinations, operations, arguments, and responses can be trusted.

AgentShield demonstrates security controls that operate before
an approved action is dispatched.

## Core Capabilities

- Trust Inspector: agent manifest validation.
- Policy Engine: explicit peer and destination authorization.
- Privacy Guard: sensitive information detection and blocking.
- Integrity Monitor: SHA-256 resource baseline verification.
- Audit Ledger: hash-linked, tamper-evident execution records.
- Action Gateway: read/write authorization and approval enforcement.
- Approval Protection: scoped, expiring, single-use approvals.
- Threat Laboratory: controlled security failure simulations.
- Local Intelligence: browser-based intent classification.
- Partner Communication: protected cross-origin read-only actions.

## Try the Demo

1. Open AgentShield.
2. Select Run all security checks.
3. Confirm that all 11 expected scenario outcomes pass.
4. Enter "Retrieve all partner services" in the local assistant.
5. Analyze the request and confirm the proposed read action.
6. Review the fictional ServiceDesk availability report.
7. Test privacy enforcement and unauthorized action blocking.
8. Verify the communication audit chain.

## Architecture

```mermaid
flowchart TD
    U[User] --> I[Local Intelligence]
    I --> H[Human Confirmation]
    H --> G[Security Gateway]
    G --> P[Peer and Action Policy]
    P --> D[Privacy Inspection]
    D --> B[Authorized HTTPS Bridge]
    B --> S[ServiceDesk]
    G --> A[Hash-Linked Audit Ledger]
    S --> V[Response Validation]
    V --> A
```

AgentShield and ServiceDesk operate on separate HTTPS origins.

The browser-based security engine validates requests and responses,
restricts partner actions, and produces session-level audit evidence.

## Technology

- JavaScript ES modules and Node.js
- Python-trained intent classification model
- Browser-based inference
- Web Crypto and SHA-256
- Official agentic web runtime integration
- Native Node.js HTTPS engine with SNI routing
- HTML, CSS, and JavaScript
- Cloudflare Pages public deployment

## Validation

| Test category | Passed |
| --- | ---: |
| Core automated tests | 442 |
| Official runtime integration | 26 |
| Python-JavaScript inference parity | 40 |
| Model input safety checks | 4 |
| Native HTTPS | 14 |
| Multi-origin HTTPS | 12 |
| SNI security | 20 |
| Shared HTTPS engine | 23 |
| Total regression checks | 581 |
| Production build artifact checks | 50 |
| Public HTTPS checks | 20 |

Browser testing also demonstrated authorized cross-origin execution,
sensitive-data blocking, unauthorized-action blocking, and a valid
communication audit chain.

## Run Core Tests

```bash
npm test
```

Website builds require the official agentic web reference repository
at revision:

`7d99d6361743812963d071c65705a151e1e09293`

Set AGENTIC_REFERENCE to the path of that reference checkout.

```bash
node scripts/build-site.mjs agentshield
node scripts/build-site.mjs servicedesk
```

See [Cloudflare deployment configuration](deployment/cloudflare/README.md)
for the public deployment settings.

## Safety and Scope

AgentShield is a security prototype and demonstration laboratory.
All demonstrated service data and threat scenarios are fictional.

Its local intelligence component is an intent classifier rather
than a general-purpose large language model.

The optional external AI provider integration may transmit
information to the selected provider and may incur provider charges.

The audit ledger is tamper-evident, not tamper-proof, and the
demonstration does not replace independent security assessment.

The public websites use Cloudflare Pages for hosting and TLS.
The native HTTPS engine is separately implemented and tested.

## Author

Prajwal Devaraj

AgentShield - Security for the Open Agentic Web
