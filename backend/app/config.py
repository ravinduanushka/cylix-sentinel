from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

# Locate .env in either the root project folder or the backend folder
ROOT_ENV = Path(__file__).resolve().parents[2] / ".env"
BACKEND_ENV = Path(__file__).resolve().parents[1] / ".env"
ENV_PATH = ROOT_ENV if ROOT_ENV.exists() else BACKEND_ENV


class Settings(BaseSettings):
    # API credentials
    groq_api_key: str
    hf_token: str
    github_token: str
    github_webhook_secret: str = "dev_secret"

    # Storage paths
    database_url: str = "sqlite:///./sentinel.db"
    chroma_persist_dir: str = "./chroma_data"

    # Agent safety and budget limits
    max_reflection_retries: int = 3
    max_tokens_per_pr: int = 60000

    # Load variables from the detected .env file
    model_config = SettingsConfigDict(env_file=str(ENV_PATH), extra="ignore")


# Global settings instance
settings = Settings()