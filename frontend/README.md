# SecOps AI | SOC Dashboard

A local, read-only React/TypeScript security operations console. This folder is
intended to be added as `frontend/` inside the existing SecOps-AI repository.
It does not replace your API, databases, or n8n workflows.

## Requirements

- Node.js 22.12+ (Node 24 LTS recommended), npm.
- Existing SecOps Compose stack running with n8n reachable at
  `http://127.0.0.1:5679`.
- Published Workflow 21 (Operational Monitoring), Workflow 20 (Jira Ticket
  Adapter), and the new Workflow 22 (SOC Dashboard API).
- Private Header Auth credential for Workflow 22, named
  `X-SecOps-Dashboard-Key`. Keep it separate from the SecOps API read key.

## Workflow contract

Workflow 22 exposes **GET** `/webhook/secops-dashboard` with Header Auth and
Respond to Webhook. It accepts exactly these operation values:

| operation | parameters | response |
|---|---|---|
| overview | none | Workflow 21 snapshot |
| cases | offset (nonnegative decimal, up to 999999; default 0) | FastAPI /v1/ops/cases?limit=25&offset=... |
| inspect | case_id (UUID) | FastAPI /v1/ops/cases/{case_id} |
| mock_ticket | case_id (UUID) | Workflow 20 mock ticket response for synthetic_lab |

Return the first JSON item without wrapping it in an array. Invalid or unsupported
requests return HTTP 400. Unauthenticated requests are rejected by the trigger.
Use the existing SecOps Read API credential for the two HTTP Request nodes. Never
give Workflow 22 an execution/approval credential or connect it to mutation workflows.

The frontend uses the known stored API fields: case, timeline, evidence,
alert_links, analyses, and case-level proposal/approval/action metadata. Evidence
and analysis record shapes can vary by API revision; absent fields are shown as
not returned rather than invented.

## Local setup

From the repository's `frontend/` directory (PowerShell):

```powershell
if (-not (Test-Path .env.local)) {
  $key = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
  Set-Content -Path .env.local -Value "SOC_DASHBOARD_KEY=$key" -Encoding ascii
}
npm ci
npm test
npm run build
npm start
```

Copy the value from .env.local into Workflow 22's Header Auth credential.
Do not share the value or put it in a VITE_ variable. Type
`http://127.0.0.1:5173` into your browser address bar. Stop the gateway with
Ctrl+C. Rebuild after editing source.

The browser requests only the same-origin /api/soc endpoint. The Node gateway
allows the four GET operations, validates identifiers, and injects its private
header when calling the fixed n8n webhook. It binds to loopback, rejects foreign
Host/Origin headers, does not enable CORS, and never serves the env file.
This local gateway does **not** implement multi-user login or analyst roles;
do not expose it publicly. No real actions or approval controls are present.
Disable saved execution data on the dashboard webhook after debugging, and never
export or share sensitive execution inputs. Data are retrieved on manual refresh;
there is no fake production-data fallback.

## Checks

- npm test: tests allowlist, UUID/offset checks, GET-only enforcement,
  server-side credential injection, cross-origin rejection, secret-file denial,
  and safe upstream errors using mocked HTTP responses.
- npm run build: TypeScript check and Vite compilation.
- Live integration: publish Workflow 22, test all four operations; confirm real
  data and compare case counts to the existing operations API.
- Negative tests: unsupported operation -> 400; missing credential on n8n
  webhook -> authentication rejection; write request at Node gateway -> 405.

Package intentionally excludes .env.local, node_modules, build output, and any
private credentials or case data. The user must run the local integration tests.
