"""Async MongoDB connection management with zero-config mock fallback."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import Request
from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from pymongo import ASCENDING, DESCENDING

from app.config import Settings

logger = logging.getLogger(__name__)


def utcnow() -> datetime:
    """Return current UTC timestamp (timezone-aware)."""
    return datetime.now(timezone.utc)


class DatabaseManager:
    """Manages async MongoDB client lifecycle, indexes, and mock fallback."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.client: Any = None
        self.db: Optional[Any] = None
        self.is_mock: bool = False

    async def connect(self) -> Any:
        """Connect to MongoDB, falling back to mongomock-motor when configured."""
        if self.settings.USE_MOCK_DB:
            self._init_mock_client()
            await self.ensure_indexes()
            return self.db

        try:
            client = AsyncIOMotorClient(
                self.settings.MONGODB_URL,
                serverSelectionTimeoutMS=self.settings.MONGODB_TIMEOUT_MS,
            )
            await client.admin.command("ping")
            self.client = client
            self.db = client[self.settings.MONGODB_DB_NAME]
            self.is_mock = False
            logger.info("Connected to MongoDB at %s", self.settings.MONGODB_URL)
        except Exception as exc:
            if not self.settings.ALLOW_MOCK_FALLBACK:
                logger.error("Failed to connect to MongoDB: %s", exc)
                raise
            logger.warning(
                "MongoDB unreachable (%s); falling back to in-memory mongomock-motor.",
                exc,
            )
            self._init_mock_client()

        await self.ensure_indexes()
        return self.db

    def _init_mock_client(self) -> None:
        """Initialize in-memory async MongoDB mock client."""
        from mongomock_motor import AsyncMongoMockClient

        self.client = AsyncMongoMockClient()
        self.db = self.client[self.settings.MONGODB_DB_NAME]
        self.is_mock = True
        logger.info("Initialized in-memory mock MongoDB (%s)", self.settings.MONGODB_DB_NAME)

    async def ensure_indexes(self) -> None:
        """Create required unique, query, and TTL indexes across collections."""
        if self.db is None:
            return

        users = self.db["users"]
        await users.create_index([("email", ASCENDING)], unique=True, name="idx_users_email_unique")
        await users.create_index([("created_at", DESCENDING)], name="idx_users_created_at")

        revoked = self.db["revoked_tokens"]
        await revoked.create_index([("jti", ASCENDING)], unique=True, name="idx_revoked_jti_unique")
        try:
            await revoked.create_index(
                [("expires_at", ASCENDING)],
                expireAfterSeconds=0,
                name="idx_revoked_expires_ttl",
            )
        except Exception as exc:
            logger.debug("TTL index creation skipped for revoked_tokens: %s", exc)

        logs = self.db["request_logs"]
        await logs.create_index([("timestamp", DESCENDING)], name="idx_logs_timestamp")
        await logs.create_index(
            [("user_id", ASCENDING), ("timestamp", DESCENDING)],
            name="idx_logs_user_timestamp",
        )
        await logs.create_index(
            [("service", ASCENDING), ("timestamp", DESCENDING)],
            name="idx_logs_service_timestamp",
        )
        await logs.create_index(
            [("status_code", ASCENDING), ("timestamp", DESCENDING)],
            name="idx_logs_status_timestamp",
        )
        if self.settings.LOG_RETENTION_DAYS > 0:
            try:
                await logs.create_index(
                    [("timestamp", ASCENDING)],
                    expireAfterSeconds=self.settings.LOG_RETENTION_DAYS * 86400,
                    name="idx_logs_retention_ttl",
                )
            except Exception as exc:
                logger.debug("TTL index creation skipped for request_logs: %s", exc)

    async def ping(self) -> bool:
        """Check whether database backend is responsive."""
        if self.db is None:
            return False
        if self.is_mock:
            return True
        try:
            await self.client.admin.command("ping")
            return True
        except Exception:
            return False

    async def close(self) -> None:
        """Close underlying client connections."""
        if self.client is not None and not self.is_mock:
            self.client.close()
        self.client = None
        self.db = None


async def get_db(request: Request) -> AsyncIOMotorDatabase:
    """FastAPI dependency returning the active async database handle."""
    db_manager: DatabaseManager = request.app.state.db_manager
    return db_manager.db
