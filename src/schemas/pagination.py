"""Shared pagination schemas for VoiceGuard API collection endpoints."""

from __future__ import annotations

import math
from typing import Generic, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


class PaginatedResponse(BaseModel, Generic[T]):
    """Standard paginated collection response."""

    items: list[T]
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    total_count: int = Field(ge=0)
    total_pages: int = Field(ge=0)

    @classmethod
    def create(
        cls, items: list[T], page: int, page_size: int, total_count: int
    ) -> PaginatedResponse[T]:
        total_pages = math.ceil(total_count / page_size) if total_count > 0 else 0
        return cls(
            items=items,
            page=page,
            page_size=page_size,
            total_count=total_count,
            total_pages=total_pages,
        )
