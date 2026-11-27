from pathlib import Path
import os

from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parents[2]

load_dotenv(BASE_DIR / ".env")


class Settings:
    rag_min_score = float(os.getenv("RAG_MIN_SCORE", "0.25"))
    correlation_window_seconds = max(1, int(os.getenv("CORRELATION_WINDOW_SECONDS", "300")))
    auth_failure_threshold = max(2, int(os.getenv("AUTH_FAILURE_THRESHOLD", "5")))
    spray_account_threshold = max(2, int(os.getenv("SPRAY_ACCOUNT_THRESHOLD", "5")))
    outbound_bytes_threshold = int(os.getenv("OUTBOUND_BYTES_THRESHOLD", "100000000"))
    anomaly_estimators = int(os.getenv("ANOMALY_ESTIMATORS", "200"))
    anomaly_contamination = float(os.getenv("ANOMALY_CONTAMINATION", "0.15"))
    anomaly_seed = int(os.getenv("ANOMALY_SEED", "42"))
    app_version = "0.1.0"
    max_upload_size_mb = int(os.getenv("MAX_UPLOAD_SIZE_MB", "10"))
    PROJECT_NAME = "CyberSentinel AI"
    API_V1_PREFIX = "/api/v1"

    DATABASE_URL = os.getenv("DATABASE_URL")

    QDRANT_PATH = os.getenv(
        "QDRANT_PATH",
        "./data/qdrant",
    )

    QDRANT_COLLECTION = os.getenv(
        "QDRANT_COLLECTION",
        "threat_intelligence",
    )

    EMBEDDING_MODEL = os.getenv(
        "EMBEDDING_MODEL",
        "sentence-transformers/all-MiniLM-L6-v2",
    )

    OPENAI_API_KEY = os.getenv(
        "OPENAI_API_KEY"
    )

    LLM_MODEL = os.getenv(
        "LLM_MODEL",
        "gpt-5.4-mini",
    )


settings = Settings()

if not settings.DATABASE_URL:
    raise RuntimeError(
        "DATABASE_URL is missing."
    )
