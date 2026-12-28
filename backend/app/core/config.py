from functools import lru_cache

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment-backed application configuration."""

    model_config = SettingsConfigDict(env_file=(".env", "../.env"), extra="ignore")

    app_name: str = "NetSentinel"
    app_env: str = "development"
    log_level: str = "INFO"
    database_url: str = "sqlite:///./netsentinel.db"
    jwt_secret_key: SecretStr = SecretStr(
        "development-only-change-this-secret-before-deploying-000000"
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=60, ge=5, le=1440)
    cors_origins: str = "http://localhost:8501"
    max_upload_mb: int = Field(default=20, ge=1, le=100)
    max_dataset_rows: int = Field(default=100_000, ge=100, le=1_000_000)
    data_dir: str = ".data"
    max_pcap_upload_mb: int = Field(default=512, ge=1, le=2048)
    max_pcap_flows: int = Field(default=2_000_000, ge=100, le=10_000_000)
    pcap_processing_timeout_seconds: int = Field(default=1800, ge=30, le=7200)
    pcap_scan_chunk_rows: int = Field(default=20_000, ge=1000, le=100_000)
    cicflowmeter_bin: str = "cicflowmeter"
    bootstrap_admin_email: str | None = None
    bootstrap_admin_password: SecretStr | None = None

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        if self.app_env.lower() == "production":
            secret = self.jwt_secret_key.get_secret_value()
            if len(secret) < 32 or secret.startswith("development-only"):
                raise ValueError("JWT_SECRET_KEY must be a unique secret of at least 32 characters")
        return self


@lru_cache

def get_settings() -> Settings:
    return Settings()


settings = get_settings()
