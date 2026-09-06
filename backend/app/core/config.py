from pathlib import Path
import os

from dotenv import load_dotenv


BASE_DIR = (
    Path(__file__).resolve().parent.parent.parent
)

load_dotenv(BASE_DIR / ".env")


class Settings:

    PROJECT_NAME = (
        "AI Cybersecurity Incident Investigator"
    )

    API_V1_PREFIX = "/api/v1"

    DATABASE_URL = os.getenv(
        "DATABASE_URL"
    )

    QDRANT_URL = os.getenv(
        "QDRANT_URL",
        "http://localhost:6333",
    )

    QDRANT_COLLECTION = os.getenv(
        "QDRANT_COLLECTION",
        "threat_intelligence",
    )

    EMBEDDING_MODEL = os.getenv(
        "EMBEDDING_MODEL",
        "sentence-transformers/all-MiniLM-L6-v2",
    )


settings = Settings()