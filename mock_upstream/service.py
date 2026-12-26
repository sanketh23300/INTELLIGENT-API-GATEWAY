"""Lightweight mock upstream microservice for local demos and integration tests."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(title="Mock Upstream Microservice", version="1.0.0")

USERS_DB: Dict[str, Dict[str, Any]] = {
    "u-1": {"id": "u-1", "name": "Alice Johnson", "email": "alice@example.com"},
    "u-2": {"id": "u-2", "name": "Bob Smith", "email": "bob@example.com"},
}

ORDERS_DB: Dict[str, Dict[str, Any]] = {
    "o-1": {"id": "o-1", "user_id": "u-1", "item": "API Gateway Pro", "amount": 49.0},
    "o-2": {"id": "o-2", "user_id": "u-2", "item": "Edge Analytics", "amount": 99.0},
}


class UserCreate(BaseModel):
    name: str
    email: str


class OrderCreate(BaseModel):
    user_id: str
    item: str
    amount: float


@app.get("/health")
async def health() -> Dict[str, str]:
    return {"status": "healthy", "service": "mock-upstream"}


@app.get("/users")
async def list_users() -> List[Dict[str, Any]]:
    return list(USERS_DB.values())


@app.get("/users/{user_id}")
async def get_user(user_id: str) -> Dict[str, Any]:
    user = USERS_DB.get(user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return user


@app.post("/users", status_code=status.HTTP_201_CREATED)
async def create_user(payload: UserCreate) -> Dict[str, Any]:
    user_id = f"u-{uuid.uuid4().hex[:6]}"
    record = {"id": user_id, **payload.model_dump()}
    USERS_DB[user_id] = record
    return record


@app.put("/users/{user_id}")
async def update_user(user_id: str, payload: UserCreate) -> Dict[str, Any]:
    record = {"id": user_id, **payload.model_dump()}
    USERS_DB[user_id] = record
    return record


@app.delete("/users/{user_id}")
async def delete_user(user_id: str) -> Dict[str, Any]:
    deleted = USERS_DB.pop(user_id, None)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return {"deleted": True, "id": user_id}


@app.get("/orders")
async def list_orders() -> List[Dict[str, Any]]:
    return list(ORDERS_DB.values())


@app.get("/orders/{order_id}")
async def get_order(order_id: str) -> Dict[str, Any]:
    order = ORDERS_DB.get(order_id)
    if not order:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Order not found")
    return order


@app.post("/orders", status_code=status.HTTP_201_CREATED)
async def create_order(payload: OrderCreate) -> Dict[str, Any]:
    order_id = f"o-{uuid.uuid4().hex[:6]}"
    record = {"id": order_id, **payload.model_dump()}
    ORDERS_DB[order_id] = record
    return record


@app.api_route("/echo", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def echo(request: Request) -> Dict[str, Any]:
    body_bytes = await request.body()
    body_text = body_bytes.decode("utf-8", errors="replace") if body_bytes else ""
    return {
        "method": request.method,
        "path": request.url.path,
        "query_params": dict(request.query_params),
        "headers": dict(request.headers),
        "body": body_text,
    }


@app.get("/slow")
async def slow_endpoint(delay: float = Query(default=2.0, ge=0.0, le=30.0)) -> Dict[str, Any]:
    await asyncio.sleep(delay)
    return {"status": "ok", "delayed_seconds": delay}


@app.get("/error")
async def error_endpoint(
    status_code: int = Query(default=500, alias="status", ge=400, le=599)
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": "simulated_upstream_error", "status": status_code},
    )
