# SecOps AI — System Architecture

## Overview

SecOps AI is a locally hosted, agentic security operations
automation platform designed to demonstrate incident intake,
AI-assisted investigation, governed response simulation,
asynchronous orchestration, and operational observability.

The platform operates exclusively within a synthetic lab.

## Architecture

```mermaid
flowchart TD
    UI[React SOC Dashboard] --> GW[Node.js Read-Only Gateway]
    GW --> SOC[n8n SOC Dashboard API]

    TEL[Synthetic Wazuh Telemetry] --> N8N[n8n Orchestration]
    SOC --> N8N

    N8N --> API[FastAPI Services]
    N8N --> WORKER[n8n Queue Worker]
    WORKER <--> REDIS[(Redis)]

    API --> AI[Agentic Investigation]
    AI --> LLM[Ollama Qwen3]
    AI --> MCP[MCP Evidence Tools]
    AI --> RAG[RAG and Runbooks]

    API <--> DB[(PostgreSQL / pgvector)]
    WORKER <--> JOBS[(Persistent Job Registry)]

    AI --> POLICY[Policy Validation]
    POLICY --> HUMAN[Human Approval]
    HUMAN --> MOCK[Simulated Response and Jira Adapter]

    API -. Metrics .-> PROM[Prometheus]
    N8N -. Metrics .-> PROM
    WORKER -. Metrics .-> PROM
    PROM --> GRAF[Grafana]
```

## Design Principles

- Evidence-grounded AI investigation
- Human-in-the-loop response authorization
- Read-only operational dashboard
- Persistent incident and audit records
- Asynchronous workflow execution
- Controlled job recovery and reconciliation
- Synthetic data and simulated external integrations
- Local service deployment with Docker Compose

## Validation Results

- 151 passing backend tests
- 4 passing frontend tests
- 20 successful sequential dashboard benchmark requests
- Average dashboard response time: 141.17 ms
- P95 dashboard response time: 482.16 ms
- 17 stored incident cases
- 19 security alerts
- 39 evidence records

Benchmark results reflect a local laboratory environment,
not production-scale throughput.

## Security Boundaries

The system does not execute real cyber response actions
or create real Jira issues. External integrations are
simulated, and the SOC Dashboard does not authorize
or execute response actions.

## Known Limitations

- Local deployment rather than production infrastructure
- No multi-user authentication on the SOC Dashboard
- Synthetic security telemetry
- Mock external response integrations
- Dependency and infrastructure maintenance warnings
- No production-scale load testing
