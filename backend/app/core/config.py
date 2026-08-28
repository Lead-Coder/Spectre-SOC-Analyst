from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    app_name: str = "CyberSentinel AI"
    app_version: str = "0.1.0"
    environment: str = "development"

    max_upload_size_mb: int = 20

    upload_dir: str = str(BASE_DIR / "data" / "uploads")
    processed_dir: str = str(BASE_DIR / "data" / "processed")
    model_dir: str = str(BASE_DIR / "data" / "models")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()