# Spectre SOC Analyst

Spectre ingests security logs, detects suspicious activity, and stores incident candidates for evidence-grounded review. The backend serves the existing Streamlit client's ingestion and incident explorer endpoints. The investigation workflow is available through the API.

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
- The frontend phase includes connecting the run and report APIs, interactive timeline and graph views, and export. Broader format and rule coverage, full MITRE coverage, retrieval relevance scoring, and evaluation on diverse telemetry remain backend work.

## References

- [MITRE ATT&CK T1110](https://attack.mitre.org/techniques/T1110/)
- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [OWASP Top 10](https://owasp.org/projects/top-ten)
