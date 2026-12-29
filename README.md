<div align="center">

<img src="assets/readme/secops-hero.gif" alt="SecOps AI — agentic security automation. Animated conceptual diagram with telemetry, investigation, human review, and mock response. 17 workflows, 155 automated tests, and 8 Docker services." width="100%">

# SecOps AI

**A local, agentic security operations platform built around n8n orchestration, evidence-grounded AI, and human-governed response.**

[![n8n](https://img.shields.io/badge/n8n-Workflow%20orchestration-EA4B71?style=flat-square&logo=n8n&logoColor=white)](https://n8n.io/)
[![FastAPI](https://img.shields.io/badge/FastAPI-API%20services-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Ollama](https://img.shields.io/badge/Ollama-Local%20LLM-243542?style=flat-square&logo=ollama&logoColor=white)](https://ollama.com/)
[![React](https://img.shields.io/badge/React-TypeScript-149ECA?style=flat-square&logo=react&logoColor=white)](https://react.dev/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white)](https://www.docker.com/)

![Validation](https://img.shields.io/badge/Local%20validation-155%20tests%20passed-17866B?style=flat-square)
![Scope](https://img.shields.io/badge/Scope-Synthetic%20lab-845DA8?style=flat-square)
![Governance](https://img.shields.io/badge/Response-Human%20reviewed%20%2F%20simulated-C58A3A?style=flat-square)

[Overview](#overview) · [Architecture](#architecture) · [Workflows](#workflow-catalog) · [Governance](#governance-and-failure-handling) · [Validation](#validation) · [Local setup](#local-setup)

</div>

---

## Overview

SecOps AI demonstrates how an automation engineer can integrate security telemetry, local language models, evidence sources, persistent incident records, and operational controls into one coordinated platform.

Rather than treating the language model as an unrestricted decision-maker, the system separates **investigation**, **policy evaluation**, **human authorization**, and **response simulation**. n8n coordinates the workflow transitions; narrowly scoped Python services implement validation, persistence, evidence retrieval, and domain logic.

The project is a **synthetic security lab and portfolio system**, not a live security product. It does not execute real remediation, create real Jira issues, or connect to production incident data.

### What the platform delivers

| Capability                | Implementation                                                                          |
| ------------------------- | --------------------------------------------------------------------------------------- |
| Telemetry normalization   | Wazuh-style synthetic lab events enriched into structured incident evidence             |
| AI-assisted investigation | Local Qwen3 inference, agent graph, MCP evidence retrieval, and RAG/runbook context     |
| Case management           | PostgreSQL and pgvector; case revisions, alerts, evidence, analysis, and audit history  |
| Governed response         | Validated response proposals, separate human approval, mock execution, and idempotency  |
| Async orchestration       | n8n queue worker, Redis, durable PostgreSQL job registry, claiming and reconciliation   |
| Incident operations       | Workflow-based control center, read-only SOC Dashboard, and mock Jira ticket inspection |
| Observability             | Prometheus metrics, Grafana dashboards, queue state, and operational snapshots          |

## Architecture

<img src="assets/readme/workflow-flow.gif" alt="Illustrative animation: telemetry progresses through n8n orchestration, evidence-grounded investigation, a policy and human review gate, and a mock recorded outcome." width="100%">

The animation is a conceptual illustration of the workflow, not a recorded execution or live metric.

```mermaid
flowchart TD
    ALERT["Synthetic Wazuh / lab events"] --> INTAKE["n8n telemetry and intake"]
    INTAKE --> API["FastAPI domain services"]
    INTAKE --> JOBS["Job submission and dispatcher"]
    JOBS --> REG[("PostgreSQL job registry")]
    WORK["n8n queue worker"] <--> REDIS[("Redis")]
    JOBS --> WORK
    WORK --> API
    API --> AGENT["Agentic investigation"]
    AGENT --> LLM["Ollama · Qwen3"]
    AGENT --> MCP["MCP evidence tools"]
    AGENT --> RAG["RAG · runbook retrieval"]
    API <--> DATA[("PostgreSQL · pgvector")]
    AGENT --> PLAN["Response planning and policy"]
    PLAN --> GATE{"Human authorization"}
    GATE -->|Approved mock action| SIM["Simulated response record"]
    GATE -->|Uncertain or rejected| HOLD["Analyst review"]
    SIM --> DATA
    SIM --> TICKET["Mock Jira ticket adapter"]
    UI["React SOC Dashboard"] --> GW["Node.js read-only gateway"]
    GW --> SOC["n8n SOC Dashboard API"]
    SOC --> API
    SOC --> TICKET
    API -. metrics .-> PROM["Prometheus"]
    WORK -. metrics .-> PROM
    INTAKE -. metrics .-> PROM
    PROM --> GRAF["Grafana"]
```

The diagram shows logical data and control relationships, not every node or physical network interface. Review the [architecture notes](docs/architecture.md) for the wider design.

<details>
<summary><b>Why separate the orchestration layer from the API?</b></summary>

n8n makes routing, sub-workflow composition, approval boundaries, asynchronous execution and operational recovery visible. FastAPI provides a small, testable boundary for domain invariants, storage, normalization and agent behavior. This separation makes the orchestration easier to inspect and lets the backend enforce rules independently of an LLM response.

</details>

### Technology stack

| Layer                | Technologies                                                                                                                                                               |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Workflow automation  | ![n8n](https://img.shields.io/badge/n8n-EA4B71?style=flat-square&logo=n8n&logoColor=white) sub-workflows, triggers, switch/IF, HTTP Request, Code, Postgres, queue workers |
| Intelligence         | Ollama, Qwen3:8b, agent graphs, Model Context Protocol (MCP), retrieval-augmented generation                                                                               |
| Domain services      | Python, FastAPI, structured validation, SQL                                                                                                                                |
| Storage and queueing | PostgreSQL, pgvector, Redis, durable job registry                                                                                                                          |
| User interface       | React, TypeScript, Vite, Node.js                                                                                                                                           |
| Observability        | Prometheus, Grafana                                                                                                                                                        |
| Validation           | pytest, Node.js test runner, PowerShell scenario harnesses                                                                                                                 |
| Local infrastructure | Docker Compose with separate application, workflow and monitoring services                                                                                                 |

## Workflow catalog

**17 named workflows** are organized by responsibility rather than the order in which they were developed. This count includes the Service Health workflow. The exported definitions are placed in `workflows/` after credential and dependency review.

| Domain                     | Workflows                                                                                                            |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Intake and telemetry       | Alert Intake · Security Telemetry Enrichment                                                                         |
| Investigation and planning | Incident Investigation · Agentic Investigation · Response Planning                                                   |
| Response and assurance     | Response Simulation · Error Handling & Recovery · Jira Ticket Adapter                                                |
| Job lifecycle              | Job Submission · Job Dispatcher · Job Recovery & Reconciliation · Queue Worker Verification                          |
| Operations and visibility  | Service Health · Operations Analytics & Evidence Audit · Control Center · Operational Monitoring · SOC Dashboard API |

## Governance and failure handling

The system treats the LLM output as advisory information, not as execution authority.

```mermaid
stateDiagram-v2
    [*] --> Evidence
    Evidence --> Investigation
    Investigation --> Advisory
    Advisory --> Proposal: Policy permits mock action
    Advisory --> ManualReview: Insufficient evidence
    Proposal --> HumanReview
    HumanReview --> Simulation: Approved and valid
    HumanReview --> ManualReview: Rejected or expired
    Simulation --> StoredResult
    StoredResult --> [*]
```

- **Evidence-grounded analysis:** structured evidence references, explicit validation and uncertainty.
- **Separation of responsibilities:** investigation, proposal, human review, and mock execution are distinct stages.
- **Fail-closed routing:** unsupported inputs and missing evidence are rejected or routed for analyst review.
- **Recovery safeguards:** interrupted jobs can be requeued when safe; uncertain outcomes are held for reconciliation; retry limits and replay prevention avoid unsafe repetition.
- **Read-only dashboard:** overview, case list, incident inspection and existing mock ticket retrieval are permitted; writes and unsupported operations are rejected.
- **Synthetic-only scope:** no real external delivery or live remediation is authorized.

## SOC Dashboard and operational experience

The local SOC console displays incident totals, priority and lifecycle distributions, service scrape health, paginated case inspection, evidence and investigation records, approval information, and existing mock ticket lookup. A server-side gateway keeps the dashboard webhook credential outside the browser.

### SOC Dashboard

The security operations console provides centralized visibility into incidents, evidence, investigation results, and simulated response operations.

![SecOps AI SOC Dashboard](screenshots/soc-dashboard.png)

### Platform Observability

Real-time service health, API performance, and workflow queue monitoring through Prometheus and Grafana.

![Platform Observability](screenshots/grafana-observability.png)

## n8n Automation Showcase

### Control Center

Centralized orchestration and routing across security operations.

![Control Center](screenshots/n8n-control-center.png)

### Agentic Investigation

AI-assisted investigation and evidence-grounded analysis.

![Agentic Investigation](screenshots/n8n-agentic-investigation.png)

### Security Telemetry Enrichment

Automated security event enrichment and incident processing.

![Security Telemetry Enrichment](screenshots/n8n-telemetry-enrichment.png)

### Job Dispatcher

Durable asynchronous job claiming and dispatch.

![Job Dispatcher](screenshots/n8n-job-dispatcher.png)

### Job Recovery & Reconciliation

Controlled retry, reconciliation, and replay prevention.

![Job Recovery](screenshots/n8n-job-recovery.png)

<details>
<summary><b>Explore the remaining 12 n8n workflows</b></summary>

### Incident Investigation

![Incident Investigation](screenshots/n8n-incident-workflow.png)

### Alert Intake

![Alert Intake](screenshots/n8n-alert-intake.png)

### Response Planning

![Response Planning](screenshots/n8n-response-planning.png)

### Response Simulation

![Response Simulation](screenshots/n8n-response-simulation.png)

### Error Handling & Recovery

![Error Handling](screenshots/n8n-error-recovery.png)

### Operations Analytics & Evidence Audit

![Evidence Audit](screenshots/n8n-evidence-audit.png)

### Job Submission

![Job Submission](screenshots/n8n-job-submission.png)

### Queue Worker Verification

![Queue Worker](screenshots/n8n-queue-worker.png)

### Jira Ticket Adapter

![Jira Ticket Adapter](screenshots/n8n-jira-adapter.png)

### Operational Monitoring

![Operational Monitoring](screenshots/n8n-operational-monitoring.png)

### Service Health

![Service Health](screenshots/n8n-service-health.png)

### SOC Dashboard API

![SOC Dashboard API](screenshots/n8n-soc-dashboard-api.png)

</details>

### Demonstration path

1. Open the SOC Dashboard and inspect the operational overview.
2. Filter the incident queue and select a synthetic incident.
3. Review stored evidence, the AI advisory, policy decision, and approval history.
4. Retrieve the stored mock ticket and verify that no new external action was created.
5. Open Grafana to view current service scrape health, request activity and worker queue state.

## Validation

The following results were observed in the local synthetic lab on **December 29, 2026**. The badges are static historical evidence, not CI status or a live health feed.

<table>
  <tr>
    <td align="center"><b>151</b><br>Backend tests passed</td>
    <td align="center"><b>4</b><br>Frontend tests passed</td>
    <td align="center"><b>17</b><br>n8n workflows</td>
    <td align="center"><b>8</b><br>Docker services</td>
  </tr>
  <tr>
    <td align="center"><b>17</b><br>Incident cases</td>
    <td align="center"><b>19</b><br>Alerts</td>
    <td align="center"><b>39</b><br>Evidence records</td>
    <td align="center"><b>1</b><br>Stored mock response</td>
  </tr>
</table>

### Performance

<img src="assets/readme/benchmark.png" alt="Twenty local dashboard overview requests: 20 completed, mean 141.17 milliseconds, P95 482.16 milliseconds, fastest 86.87 milliseconds. The line chart includes two high-latency requests near the beginning." width="100%">

| Local dashboard overview benchmark |    Result |
| ---------------------------------- | --------: |
| Sequential requests completed      |   20 / 20 |
| Mean                               | 141.17 ms |
| P95 (nearest-rank method)          | 482.16 ms |
| Minimum                            |  86.87 ms |
| Maximum                            | 525.93 ms |

The benchmark measures the **dashboard request path**, not LLM inference time, production scalability or concurrent throughput. See the [raw CSV](docs/performance-benchmark.csv).

### Acceptance evidence

| Scenario                                     | Observed result                                                     |
| -------------------------------------------- | ------------------------------------------------------------------- |
| Backend automated suite                      | 151 passed; reported duration 3.91 s; maintenance warnings remain   |
| Frontend automated suite                     | 4 passed                                                            |
| Four dashboard API operations                | Overview, cases, inspect, mock ticket all succeeded                 |
| Unsupported operation and invalid identifier | Rejected                                                            |
| POST to read-only gateway                    | Rejected                                                            |
| Missing webhook credential                   | Rejected                                                            |
| Persisted simulated action count             | Remained 1 after dashboard verification                             |
| Job-registry recovery scenarios              | 4 succeeded, 3 intentionally held for manual review at verification |
| Prometheus scrape target health              | API, main n8n and worker all UP in the observed snapshot            |

The API Errors panel returned no data at the benchmark snapshot; this is not treated as proof of a zero error rate.

<details>
<summary><b>Repository test coverage areas</b></summary>

Agent graph, intake, investigations, case investigation, reliability, human review, MCP evidence, operations routes, policy, RAG context, response planning and simulation, runbooks, schemas, and telemetry. The backend suite used an isolated validation image with a read-only project mount and no network access.

</details>

## Repository layout

```text
SecOps-AI/
├── assets/
│   └── readme/              Animated diagrams and benchmark figure
├── database/migrations/    Application schema and audit permissions
├── docs/                   Architecture, data contracts, triage policy, benchmark
├── evaluation/             Scenario runners and lab evaluation reports
├── evidence/               Synthetic verification artifacts (review before sharing)
├── fixtures/               Synthetic alerts and assets
├── frontend/               React console, gateway, and frontend tests
├── infrastructure/         Docker Compose, job registry and recovery SQL
├── observability/          Prometheus and Grafana configuration
├── runbooks/               Versioned response guidance
├── services/api/           FastAPI, investigation and persistence
├── tests/                  Backend test suite
└── workflows/              Reviewed n8n workflow definitions
```

## Local setup

> This is a multi-service local lab. Reproducing the system requires configuring secrets, applying schema migrations and provisioning n8n before enabling workflows. The commands below are a setup outline for the existing project, not an independently verified one-command installer.

### Prerequisites

- Docker Desktop / Docker Compose; Windows with PowerShell was used during development.
- Node.js 22.12+ and npm for the dashboard.
- Ollama with the configured local model available (Qwen3:8b was used in the observed lab).
- A self-hosted n8n instance, configured credentials and sufficient local compute.

### 1. Infrastructure

Review the [infrastructure environment template](infrastructure/.env.example), Compose files, migrations and initialization SQL. Create a private local environment file with fresh credentials; never reuse or commit example secrets. In the existing development layout, Compose options are:

```powershell
$dc = @(
    "-p", "secops-ai",
    "-f", "infrastructure/compose.yaml",
    "-f", "infrastructure/compose.queue.yaml",
    "-f", "infrastructure/compose.observability.yaml"
)

docker compose @dc ps
```

For a fresh installation, supply the required environment variables before starting the stack, apply the migration files in order, provision the job registry/dispatcher/recovery SQL and seed the synthetic lab data and knowledge catalog using the project's setup procedures. Do not run destructive initialization against an existing data store.

### 2. n8n workflows

Import the reviewed definitions into a dedicated lab instance. Rebind credential references to local credentials, verify sub-workflow references by ID, inspect any hard-coded lab case IDs, and publish required dependencies before their callers. Do not activate schedules or response workflows until their synthetic-only scope and read-only boundaries have been verified.

The dashboard webhook is `GET /webhook/secops-dashboard` with Header Auth using `X-SecOps-Dashboard-Key`. The dashboard gateway is configured for the local n8n endpoint on port 5679. Refer to the [frontend README](frontend/README.md) for the dashboard API contract.

### 3. SOC Dashboard

Once the stack and the necessary workflows are ready:

```powershell
cd frontend
# Create .env.local from .env.example with a fresh private dashboard key.
npm ci
npm test
npm run build
npm start
```

Set the same `SOC_DASHBOARD_KEY` in the n8n Header Auth credential. Never expose the key as a browser-side environment variable.

| Local interface in the configured lab | Address                 |
| ------------------------------------- | ----------------------- |
| SOC Dashboard                         | `http://127.0.0.1:5173` |
| n8n                                   | `http://127.0.0.1:5679` |
| SecOps API                            | `http://127.0.0.1:8001` |
| Prometheus                            | `http://127.0.0.1:9090` |
| Grafana                               | `http://127.0.0.1:3001` |

### 4. Read-only verification

With the dashboard gateway running:

```powershell
Invoke-RestMethod "http://127.0.0.1:5173/api/soc?operation=overview"
```

The expected response is a synthetic lab snapshot with `read_only: true` and `action_authorized: false`. Data values depend on the records in the local lab.

### 5. Backend testing

Use the isolated validation image derived from the running API image, with pytest and the development requirements installed. From the project root, the verified test invocation was:

```powershell
$repo = (Get-Location).Path

docker run --rm --network none `
    --mount "type=bind,source=$repo,target=/repo,readonly" `
    --mount "type=bind,source=$repo\fixtures,target=/app/fixtures,readonly" `
    --mount "type=bind,source=$repo\runbooks,target=/app/runbooks,readonly" `
    -w /repo/services/api `
    -e PYTHONPATH=/repo/services/api `
    -e PYTHONDONTWRITEBYTECODE=1 `
    --entrypoint python `
    secops-ai-api-validation:local -m pytest -q -p no:cacheprovider /repo/tests
```

The image `secops-ai-api-validation:local` is a private local test image that must first be built from the project's API image using its test dependencies. It is not a published image. Running the tests against the live incident database is not required.

## Scope and limitations

- Local, synthetic lab; not a hardened production SOC or a substitute for analyst judgment.
- Mock Jira adapter and simulated response records; no live incident remediation or external delivery.
- Local dashboard has no multi-user identity/role system; do not expose it publicly.
- Performance is from a small sequential local benchmark; no concurrent, production-scale or availability-SLA testing.
- Follow-up maintenance includes PostgreSQL version compatibility, n8n runner configuration/deprecations, and test dependency warnings.
- Raw exports, real credentials, private execution data and secrets must remain outside source control. Workflow import and setup must be reviewed on a clean instance.

---

<div align="center">

**Built by Jonathan Mirabal**  
AI automation · Agentic systems · Workflow orchestration · Systems integration

</div>
