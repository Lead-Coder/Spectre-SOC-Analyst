# Spectre SOC Analyst

Spectre is a locally runnable security operations console for investigating suspicious activity in uploaded logs. It helps an analyst move from a raw authentication, server, network, or application record to an incident candidate, inspect the evidence behind it, and record a review decision.

## What you can do

| Feature | What it provides |
| --- | --- |
| Log ingestion | Upload JSON, TXT, or LOG files, paste text, or load one of six synthetic scenarios. The ingestion summary reports parsed, duplicate, and rejected records. Original messages remain available for inspection. |
| Dashboard and event explorer | Review counts and charts for a selected ingestion. Search normalized events, filter by category, severity, user, IP address, or anomaly status, and open the original evidence. |
| Explainable detection | Combine Isolation Forest with rules for patterns such as repeated authentication failures, a later successful login, and large outbound transfers. Incident candidates show matched event IDs, anomaly comparisons, and a risk-score breakdown. |
| Investigation workspace | Start an investigation and follow its persisted run status. Inspect the event timeline, explore observed and inferred relationships in the graph, and review evidence-linked findings, limited MITRE ATT&CK mappings, and advisory recommendations when a report is available. |
| Knowledge and similarity search | Search curated cybersecurity guidance stored in local Qdrant. Historical similarity compares sanitized detection patterns from indexed incidents. |
| Analyst review and reporting | Record notes, mark cases as resolved or false positive, review earlier runs, and export saved reports as PDF or JSON. Analyst decisions are stored separately from model findings. |
| Benchmarks and system health | Run the bundled event-level evaluation, compare Isolation Forest, rules, and hybrid detection, and check backend dependency status. |

## How an investigation works

1. **Ingest and detect.** FastAPI normalizes incoming records and stores them in PostgreSQL. Isolation Forest flags unusual events, and deterministic rules correlate telemetry into incident candidates.
2. **Investigate.** LangGraph runs three specialized agents for detection and triage, investigation and threat intelligence, and response and reporting. The pipeline uses selected normalized fields and entity aliases for provider calls. Raw log messages stay in the local database.
3. **Validate and review.** The backend checks event and source references before saving the report. Retrieved knowledge provides investigative context, and uploaded logs supply incident evidence. Reference checks verify that citations point to available evidence. An analyst still evaluates whether that evidence supports the finding.

The Streamlit frontend uses Plotly for timeline and graph views. The Python backend uses FastAPI, SQLAlchemy, PostgreSQL, scikit-learn, LangChain, and LangGraph. Embedded Qdrant uses the MiniLM Sentence Transformers model for retrieval.

Ingestion, detection, and evidence review are available without a working model provider. AI reports require access to the configured provider. The latest live smoke test hit an OpenAI rate limit at triage, and the full investigation workflow was tested with mocked model responses.

## Local setup

Install Python 3.12 and start a local PostgreSQL service. From a PostgreSQL administrative session, create a database owned by a dedicated local application user. Use your own password.

```sql
CREATE ROLE soc_user LOGIN PASSWORD 'replace-me';
CREATE DATABASE soc_analyst OWNER soc_user;
```

From PowerShell in this repository:

```powershell
Set-Location backend
py -3.12 -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
```

If a backend environment already exists, keep it and add the variables from `.env.example` as needed. Set `DATABASE_URL` and, for the investigation API, `OPENAI_API_KEY` and `LLM_MODEL`. The app uses embedded Qdrant, which opens its local data directory on demand. Index the corpus before starting the API and stop the API before running the indexer again. Embedded Qdrant permits one process per data directory.

```powershell
.\venv\Scripts\python.exe -m scripts.index_threat_intel
.\venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

FastAPI startup creates missing tables, including the additive `investigation_runs` table. This phase requires no changes to existing table columns. Existing report and event records stay in their original tables. Listen on loopback for local use.

## Demonstrate an investigation

Run these commands in a second PowerShell session from `backend`. An OpenAI credential with access to the configured model is required for the final steps.

```powershell
$api = 'http://127.0.0.1:8000/api/v1'
Invoke-RestMethod "$api/health/dependencies"
$upload = curl.exe -fsS -F 'file=@scripts/sample_security.json' "$api/ingestion/file" | ConvertFrom-Json
$incidents = Invoke-RestMethod "$api/incidents/$($upload.ingestion_id)"
$incident = $incidents.incidents | Where-Object { $_.incident_type -eq 'success_after_failures' } | Select-Object -First 1
$evidence = Invoke-RestMethod "$api/investigation/$($incident.incident_id)/evidence"
$queued = Invoke-RestMethod -Method Post "$api/investigation/$($incident.incident_id)"
do {
    Start-Sleep -Seconds 2
    $result = Invoke-RestMethod "$api/investigation/runs/$($queued.run_id)"
} while ($result.status -in 'queued', 'running')
$result | ConvertTo-Json -Depth 30
```

Use `/docs` for OpenAPI. Routes below are relative to `/api/v1`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health`, `/health/dependencies` | App, PostgreSQL, and embedded Qdrant health |
| POST | `/ingestion/file`, `/ingestion/text` | Upload JSON, TXT, LOG, or paste text |
| GET | `/ingestion`, `/ingestion/{ingestion_id}` | Ingestion history and details |
| GET | `/incidents/{ingestion_id}` | Incident candidates and detection breakdowns |
| GET | `/incidents/{ingestion_id}/events`, `/incidents/{ingestion_id}/summary` | Events and ingestion summary |
| GET | `/threat-intelligence/health` | Index readiness |
| POST | `/threat-intelligence/search` | Query general and MITRE knowledge |
| POST | `/investigation/{incident_id}` | Start a run and receive a run ID with HTTP 202 |
| GET | `/investigation/{incident_id}/runs` | Previous runs |
| GET | `/investigation/{incident_id}/evidence` | Incident evidence, timeline, and graph |
| GET | `/investigation/runs/{run_id}` | Run status, stage outputs, and structured report |

Event and incident lists support `limit`, `offset`, and `event_type` or `severity`, respectively. Report states include `partial` when retrieval fails or reference checks reject items. A failed stage leaves earlier outputs available on the run.

## Verification

Run from `backend`.

```powershell
.\venv\Scripts\python.exe -B -m unittest scripts.test_phase_one -v
$env:SOC_TEST_POSTGRES = '1'
.\venv\Scripts\python.exe -B -m unittest scripts.test_phase_one -v
Remove-Item Env:SOC_TEST_POSTGRES
.\venv\Scripts\python.exe -B -m scripts.evaluate_phase_one
.\venv\Scripts\python.exe -B -m scripts.test_rag
.\venv\Scripts\python.exe -B -m scripts.smoke_investigation
```

The PostgreSQL test creates tables in a transaction-local schema and rolls back the transaction after the test. Automated agent tests inject deterministic responses. The local Qdrant unit test uses fixed embeddings. The two smoke modules exercise the indexed corpus and the configured model separately.

The evaluation scores event-level flagging from the JSON fixture. It deduplicates records, runs detection without labels, and compares the candidate event IDs with the expected event IDs derived from the separate ground truth. The fixture covers routine auth, repeated failures followed by success, possible spraying, a large transfer, a duplicate, and a malformed record. Its results measure coverage of those constructed scenarios.

## Current scope

- Original messages and metadata stay in PostgreSQL. Provider calls receive up to 250 normalized events per run, with allowlisted fields and per-run entity aliases. Reports preserve the full local evidence scope.
- Identifier checks constrain cited evidence and retrieved sources. Analyst review is still needed to assess what the cited events support.
- Rules cover selected authentication, outbound volume, and explicit audit events for logging changes, role grants, and service registration. The ATT&CK mapping covers the parent technique T1110 for supported authentication patterns. The knowledge corpus is a starting set.
- ML comparisons use an ingestion-local median. Naive ISO timestamps are interpreted as UTC. Yearless syslog timestamps remain unknown.
- Background jobs run in the API process. Process interruptions can leave a queued or running record that requires a new investigation request.
- Broader format and rule coverage, full MITRE coverage, retrieval relevance scoring, and evaluation on diverse telemetry remain backend work.

## References

- [MITRE ATT&CK T1110](https://attack.mitre.org/techniques/T1110/)
- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [OWASP Top 10](https://owasp.org/projects/top-ten)


## Phase 2 workspaces

The local Streamlit application reads FastAPI for dashboard metrics, uploaded and stored ingestions, events, investigation runs, analyst review history, benchmarks, and operational health.

```mermaid
flowchart LR
    UI[Streamlit console] --> API[FastAPI]
    API --> PG[(PostgreSQL)]
    API --> Detection[Normalization and hybrid detection]
    API --> Graph[Three-agent LangGraph]
    Graph --> Qdrant[(Embedded Qdrant)]
    Graph --> Provider[Configured model provider]
    Graph --> PG
```

From the repository root, with the backend already running:

```powershell
Set-Location frontend
py -3.12 -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1
```

Visit http://127.0.0.1:8501. Set API_BASE_URL in frontend/.env if the backend uses a different local address. In Log Ingestion, load the synthetic mixed logs. Open the Investigation workspace to inspect the observed timeline, risk breakdown, and evidence graph. Start a run, follow its persisted status, and select a completed run for PDF or JSON export. Analyst notes and workflow status are available even if the model provider fails. Run the synthetic detection comparison from Benchmarks.

Local auth is disabled by default for compatibility. To enable it, set SOC_REQUIRE_AUTH=1, configure SOC_ANALYST_USER and SOC_ADMIN_USER, and generate their SOC_ANALYST_PASSWORD_HASH and SOC_ADMIN_PASSWORD_HASH values separately from backend with:

```powershell
.\venv\Scripts\python.exe -m scripts.hash_password
```

Use authentication on loopback. HTTP Basic requires HTTPS if a separate trusted deployment exposes the traffic. SOC_ENABLE_QUESTIONS=1 enables optional bounded model calls for incident questions. The main investigation retains exactly three agents. Run the Streamlit workspace tests from frontend with .\venv\Scripts\python.exe -B -m unittest test_workspaces -v.

The backend creates analyst_review_entries and evaluation_runs on startup. The additional endpoints under /api/v1 are GET /health/session, GET and POST /investigation/{incident_id}/review, GET /investigation/{incident_id}/similar, POST /investigation/{incident_id}/question, GET and POST /evaluation, and GET /audit. The operations view projects persisted ingestion, investigation and analyst review records. Similarity indexes newly completed investigations only, in a separate local Qdrant collection.

The graph uses the existing Plotly stack. The frontend is scoped to a selected ingestion for dashboard and event analysis. Six synthetic scenarios are available in Log Ingestion. Benchmarks use the mixed fixture. Broader corpus and ATT&CK coverage, recommendation acknowledgements, full audit provenance, rate limiting, and report-quality benchmarking remain open.

For curated retrieval scoring, stop the API so the index is available, then run .\venv\Scripts\python.exe -B -m scripts.evaluate_retrieval from backend. The script prints per-query results and measures document hits within the first three returned chunks, including the first model load in latency.
