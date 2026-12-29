"""Liveness endpoint.

It reports only that the process is serving requests. It does not check
PostgreSQL or any other dependency.
"""

from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    service: Literal["sentinel-gate"] = "sentinel-gate"


@router.get("/health")
def health() -> HealthResponse:
    return HealthResponse()
