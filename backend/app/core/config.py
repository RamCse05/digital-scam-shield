from functools import lru_cache
from typing import List, Literal, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    app_name: str = "DIGITAL SCAM SHIELD API"
    app_version: str = "0.3.0"
    environment: str = "development"
    api_v1_prefix: str = "/api/v1"
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://127.0.0.1:8080"
    storage_backend: Literal["sqlite", "dynamodb"] = "sqlite"
    database_path: str = "data/scans.db"
    aws_region: str = "ap-southeast-1"
    dynamodb_table_name: str = "digital-scam-shield-scans"
    virustotal_api_key: Optional[str] = None
    virustotal_cache_ttl_seconds: int = 86400
    urlscan_api_key: Optional[str] = None
    sandbox_cache_ttl_seconds: int = 86400

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", case_sensitive=False, extra="ignore")

    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

@lru_cache
def get_settings() -> Settings:
    return Settings()
