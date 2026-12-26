"""Application configuration powered by Pydantic BaseSettings."""

from functools import lru_cache
from typing import Dict, List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed environment-driven gateway settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # Application
    APP_NAME: str = "Intelligent API Gateway"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    CORS_ORIGINS: List[str] = Field(default_factory=lambda: ["*"])

    # Database (MongoDB)
    MONGODB_URL: str = "mongodb://localhost:27017"
    MONGODB_DB_NAME: str = "intelligent_api_gateway"
    USE_MOCK_DB: bool = False
    ALLOW_MOCK_FALLBACK: bool = True
    MONGODB_TIMEOUT_MS: int = 2000
    LOG_RETENTION_DAYS: int = 30

    # Authentication & Security
    JWT_SECRET_KEY: str = "dev-insecure-secret-key-change-in-production-32bytes-min"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # Optional startup admin seed
    DEFAULT_ADMIN_EMAIL: str = ""
    DEFAULT_ADMIN_PASSWORD: str = ""

    # Rate Limiting (sliding-window)
    RATE_LIMIT_REQUESTS: int = 60
    RATE_LIMIT_IP_REQUESTS: int = 30
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    RATE_LIMIT_ADMIN_MULTIPLIER: int = 5
    RATE_LIMIT_EXEMPT_PATHS: List[str] = Field(
        default_factory=lambda: ["/health", "/docs", "/redoc", "/openapi.json"]
    )

    # Reverse Proxy & Circuit Breaker
    UPSTREAM_SERVICES: Dict[str, str] = Field(
        default_factory=lambda: {
            "users": "http://localhost:8001",
            "orders": "http://localhost:8001",
            "mock": "http://localhost:8001",
        }
    )
    UPSTREAM_TIMEOUT_SECONDS: float = 5.0
    UPSTREAM_MAX_CONNECTIONS: int = 200
    UPSTREAM_MAX_KEEPALIVE: int = 100
    CIRCUIT_BREAKER_FAILURE_THRESHOLD: int = 5
    CIRCUIT_BREAKER_RECOVERY_TIMEOUT: float = 30.0
    CIRCUIT_BREAKER_HALF_OPEN_MAX_CALLS: int = 2

    # Async Request Logging
    LOG_QUEUE_MAX_SIZE: int = 10000
    LOG_BATCH_SIZE: int = 50
    LOG_FLUSH_INTERVAL_SECONDS: float = 0.5


@lru_cache
def get_settings() -> Settings:
    """Return cached settings singleton."""
    return Settings()
