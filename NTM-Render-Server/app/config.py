from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")
    app_name: str = "NTM-Mesh Control Plane"
    environment: str = Field(default="development", alias="NTM_ENVIRONMENT")
    admin_token: str = Field(default="", alias="NTM_ADMIN_TOKEN")
    bootstrap_admin_password: str = Field(default="", alias="NTM_BOOTSTRAP_ADMIN_PASSWORD")
    bootstrap_recovery_code: str = Field(default="", alias="NTM_BOOTSTRAP_RECOVERY_CODE")
    master_key_file: str = Field(default="./data/ntm.master.key", alias="NTM_MASTER_KEY_FILE")
    database_path: str = Field(default="./data/ntm_mesh.db", alias="NTM_DATABASE_PATH")
    heartbeat_timeout_seconds: int = Field(default=120, ge=15, le=86400)
    rate_limit_per_minute: int = Field(default=1200, ge=10, le=10000)
    trusted_hosts: str = Field(default="localhost,127.0.0.1", alias="NTM_TRUSTED_HOSTS")
    docs_enabled: bool = Field(default=False, alias="NTM_DOCS_ENABLED")
    max_file_size: int = Field(default=52428800, alias="NTM_MAX_FILE_SIZE", ge=1024, le=1073741824)
    file_storage_dir: str = Field(default="./data/files", alias="NTM_FILE_STORAGE_DIR")
    overlay_cidr: str = Field(default="10.77.0.0/16", alias="NTM_OVERLAY_CIDR")
    dataset_ttl_hours: int = Field(default=72, ge=1, le=720, alias="NTM_DATASET_TTL_HOURS")
    public_url: str = Field(default="", alias="NTM_PUBLIC_URL")
    bind_host: str = Field(default="127.0.0.1", alias="NTM_BIND_HOST")
    storage_pull_seconds: int = Field(default=20, ge=5, le=3600, alias="NTM_STORAGE_PULL_SECONDS")

    @property
    def production(self) -> bool:
        return self.environment.lower() == "production"

    @property
    def allowed_hosts(self) -> list[str]:
        return [x.strip() for x in self.trusted_hosts.split(",") if x.strip()]

@lru_cache
def get_settings() -> Settings:
    return Settings()
