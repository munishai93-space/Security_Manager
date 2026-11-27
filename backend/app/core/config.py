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
    session_signing_key: str = ""
    proxy_shared_secret: str = ""  # shared only with the reverse proxy
    # Key management (see docs/SECURITY_DECISIONS.md): "file" keyring or "transit" (OpenBao/Vault)
    key_provider: str = "file"
    keyring_dir: str = ""        # file provider: directory of <key_id>.key files (mode 600)
    active_key_id: str = ""      # file provider: key used for new wraps
    transit_url: str = ""        # transit provider: https://... (http only for localhost)
    transit_key_name: str = ""
    transit_token: str = ""      # injected from the environment / secret store, never committed

    @model_validator(mode="after")
    def require_prod_settings(self) -> "Settings":
        if self.app_env is AppEnv.production:
            required = ["database_url", "session_signing_key", "proxy_shared_secret"]
            required += (["transit_url", "transit_key_name", "transit_token"]
                         if self.key_provider == "transit" else ["keyring_dir", "active_key_id"])
            missing = [name for name in required if not getattr(self, name)]
            if missing:
                # Report names only, never values.
                raise ValueError(f"Missing required production settings: {missing}")
        return self


def get_settings() -> Settings:
    return Settings()
