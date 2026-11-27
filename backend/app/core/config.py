"""Environment-aware settings. No secrets are hardcoded here."""
from enum import Enum

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class AppEnv(str, Enum):
    development = "development"
    test = "test"
    production = "production"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: AppEnv = AppEnv.development
    database_url: str = ""
    kms_key_id: str = ""
    session_signing_key: str = ""
    proxy_shared_secret: str = ""  # shared only with the reverse proxy

    @model_validator(mode="after")
    def require_prod_settings(self) -> "Settings":
        if self.app_env is AppEnv.production:
            missing = [
                name
                for name in ("database_url", "kms_key_id", "session_signing_key", "proxy_shared_secret")
                if not getattr(self, name)
            ]
            if missing:
                # Report names only, never values.
                raise ValueError(f"Missing required production settings: {missing}")
        return self


def get_settings() -> Settings:
    return Settings()
