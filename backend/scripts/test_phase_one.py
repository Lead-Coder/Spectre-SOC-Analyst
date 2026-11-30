import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from langchain_core.embeddings import Embeddings
from qdrant_client import QdrantClient
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base, engine, get_db
from app.main import app
from app.rag import vector_store
from app.rag.document_loader import load_and_split_knowledge
from app.services.rag_service import rag_service
from app.services.normalization_service import LogNormalizer
from app.services.parser_service import LogParser
from app.services import investigation_service


def authentication_logs():
    start = datetime(2026, 10, 1, 12, tzinfo=timezone.utc)
    return [{
        "timestamp": (start + timedelta(seconds=index * 10)).isoformat(),
        "event_type": "authentication", "action": "login", "username": "analyst",
        "source_ip": "192.0.2.27", "status": "failed" if index < 5 else "success",
    } for index in range(6)]


class FixtureEmbeddings(Embeddings):
    def embed_documents(self, texts):
        return [self.embed_query(text) for text in texts]

    def embed_query(self, text):
        return [1.0, 0.0]


class PhaseOneTests(unittest.TestCase):
    def test_local_qdrant_index_and_filter(self):
        documents = load_and_split_knowledge()
        client = QdrantClient(location=":memory:")
        self.addCleanup(client.close)
        with (patch.object(vector_store, "get_qdrant_client", return_value=client),
              patch.object(vector_store, "get_embeddings", return_value=FixtureEmbeddings())):
            self.assertFalse(vector_store.collection_exists())
            vector_store.create_vector_store(documents)
            count = client.count(vector_store.settings.QDRANT_COLLECTION, exact=True).count
            vector_store.create_vector_store(documents)
            self.assertEqual(client.count(vector_store.settings.QDRANT_COLLECTION, exact=True).count, count)
            matches = rag_service.search("authentication", knowledge_type="mitre")
            self.assertTrue(matches)
            self.assertTrue(all(item["metadata"]["knowledge_type"] == "mitre" for item in matches))

    def test_demo_rule_expectations(self):
        from pathlib import Path
        from app.services.correlation_service import EventCorrelator

        directory = Path(__file__).resolve().parent
        expected = json.loads((directory / "demo_ground_truth.json").read_text())["expected_rule_candidates"]
        for scenario, categories in expected.items():
            with self.subTest(scenario=scenario):
                records = LogParser().parse_file(str(directory / f"demo_{scenario}.json"))
                incidents = EventCorrelator().create_incidents(LogNormalizer().normalize(records))
                self.assertEqual({item.incident_type for item in incidents}, set(categories))

    def test_similarity_index(self):
        from app.services import similarity_service

        client = QdrantClient(location=":memory:")
        self.addCleanup(client.close)
        incident_ids = [str(uuid4()), str(uuid4())]
        report = {"overview": {"incident_type": "success_after_failures"},
                  "detection": {"rules": [{"rule_id": "repeated_auth_failures"}]}}
        with (patch.object(similarity_service, "get_qdrant_client", return_value=client),
              patch.object(similarity_service, "get_embeddings", return_value=FixtureEmbeddings())):
            for incident_id in incident_ids:
                similarity_service.index_incident("first", incident_id, report)
                similarity_service.index_incident("latest", incident_id, report)
            match, = similarity_service.similar_incidents(incident_ids[0], 5)
            self.assertEqual(match["incident_id"], incident_ids[1])
            self.assertEqual(match["run_id"], "latest")
            self.assertEqual(match["shared_rules"], ["repeated_auth_failures"])

    def test_optional_auth_and_role(self):
        from app.core.auth import password_hash

        salt = bytes(16)
        with patch.dict(os.environ, {"SOC_REQUIRE_AUTH": "1", "SOC_ANALYST_USER": "analyst",
                                    "SOC_ANALYST_PASSWORD_HASH": f"{salt.hex()}:{password_hash('test', salt)}"}):
            client = TestClient(app)
            self.assertEqual(client.get("/api/v1/ingestion").status_code, 401)
            self.assertEqual(client.get("/api/v1/health/session", auth=("analyst", "wrong")).status_code, 401)
            self.assertEqual(client.get("/api/v1/health/session", auth=("analyst", "test")).json(), {"role": "analyst"})
            self.assertEqual(client.get("/api/v1/health/dependencies", auth=("analyst", "test")).status_code, 403)

    def test_text_parsing(self):
        line = "2026-10-01T12:05:00+02:00 gateway sshd[123]: Failed password for analyst from 192.0.2.27 port 53144 ssh2"
        rows = LogParser().parse_text_content(f"{line}\n{line}")
        event, = LogNormalizer().normalize(rows)
        self.assertEqual(event.timestamp.hour, 10)
        self.assertEqual(event.source_port, 53144)
        self.assertEqual(event.message, line)
        self.assertEqual(event.username, "analyst")

    def test_ingest_investigate_and_retrieve(self):
        if os.getenv("SOC_TEST_POSTGRES") == "1":
            connection = engine.connect()
            self.addCleanup(connection.close)
            transaction = connection.begin()
            self.addCleanup(transaction.rollback)
            schema = f"soc_test_{uuid4().hex}"
            connection.execute(text(f"CREATE SCHEMA {schema}"))
            connection.execute(text(f"SET LOCAL search_path TO {schema}"))
            Base.metadata.create_all(connection)
            session = sessionmaker(bind=connection, join_transaction_mode="create_savepoint")
        else:
            db_engine = create_engine(
                "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool,
            )
            Base.metadata.create_all(db_engine)
            self.addCleanup(db_engine.dispose)
            session = sessionmaker(bind=db_engine)

        def test_db():
            with session() as db:
                yield db

        app.dependency_overrides[get_db] = test_db
        self.addCleanup(app.dependency_overrides.clear)
        client = TestClient(app)
        logs = authentication_logs()
        with patch.object(investigation_service, "SessionLocal", session):
            response = client.post("/api/v1/ingestion/file", files={
                "file": ("auth.json", json.dumps([*logs, logs[0], 42]), "application/json"),
            })
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["summary"], {
                "total": 8, "parsed": 6, "rejected": 1, "duplicates": 1,
            })
            ingestion_id = response.json()["ingestion_id"]
            incident, = client.get(f"/api/v1/incidents/{ingestion_id}").json()["incidents"]
            incident_id = incident["incident_id"]
            self.assertEqual(incident["incident_type"], "success_after_failures")
            review_path = f"/api/v1/investigation/{incident_id}/review"
            self.assertEqual(client.get(review_path).json()["status"], "new")
            self.assertEqual(client.post(review_path, json={"status": "resolved", "note": ""}).status_code, 422)
            self.assertEqual(client.post(review_path, json={
                "status": "under_review", "note": "Check authentication history.",
            }).status_code, 201)
            self.assertEqual(client.get(review_path).json()["history"][0]["status"], "under_review")
            evaluation = client.post("/api/v1/evaluation")
            self.assertEqual(evaluation.status_code, 201)
            self.assertEqual(len(evaluation.json()["metrics"]["methods"]), 3)
            self.assertEqual(client.get("/api/v1/evaluation").json()[0]["id"], evaluation.json()["id"])
            audit = client.get("/api/v1/audit", params={"incident_id": incident_id})
            self.assertEqual(audit.status_code, 200)
            self.assertEqual(audit.json()[0]["operation"], "analyst_review")
            evidence_id = incident["event_ids"][0]
            statement = {"description": "Authentication sequence", "event_ids": [evidence_id]}
            invalid = {"description": "Invalid reference", "event_ids": ["unrelated-event"]}
            triage = {"indicators": [statement]}
            investigation = {"findings": [statement, invalid], "hypotheses": [], "attack_chain": [statement],
                             "source_ids": ["unrelated-source"]}
            response = {"recommendations": [invalid], "executive_summary": "Review authentication activity."}
            prefix = "app.ai.investigation_graph."
            with (patch(prefix + "run_triage_agent", return_value=triage) as triage_agent,
                  patch(prefix + "run_investigation_agent", return_value=investigation) as investigation_agent,
                  patch(prefix + "run_response_agent", return_value=response) as response_agent,
                  patch(prefix + "rag_service.search", return_value=[])):
                if os.getenv("SOC_TEST_POSTGRES") == "1":
                    with patch("app.api.routes.investigation.execute_run") as worker:
                        started = client.post(f"/api/v1/investigation/{incident_id}")
                    worker.assert_called_once()
                    investigation_service.execute_run(started.json()["run_id"])
                else:
                    started = client.post(f"/api/v1/investigation/{incident_id}")
                self.assertEqual(started.status_code, 202, started.text)
                run = client.get(f"/api/v1/investigation/runs/{started.json()['run_id']}").json()
                self.assertEqual(run["status"], "partial", run)
                provider_events = triage_agent.call_args.args[0]["events"]
                self.assertTrue(all("message" not in event for event in provider_events))
                self.assertTrue(all(event["source_ip"].startswith("ip-") for event in provider_events))
                self.assertEqual(run["validation"]["rejected_items"], 3)
                self.assertEqual(run["report"]["mitre_mappings"][0]["technique_id"], "T1110")
                self.assertEqual(len(run["report"]["timeline"]), 6)
                self.assertTrue(any(not edge["observed"] for edge in run["report"]["attack_graph"]["edges"]))
                self.assertEqual(run["report"]["investigation"]["findings"], [statement])
                self.assertEqual(run["report"]["response"]["recommendations"], [])
                for agent in (triage_agent, investigation_agent, response_agent):
                    agent.assert_called_once()


if __name__ == "__main__":
    unittest.main()
