"""Input contracts for the local console."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class CaseInput(Input):
    id: str = Field("", max_length=40)
    title: str = Field(min_length=1, max_length=120)
    status: Literal["Open", "Investigating", "Escalated", "Closed"]
    notes: str = Field("", max_length=4000)
    disposition: str = Field("", max_length=400)
    ids: list[str] = Field(max_length=10)


class Mapping(Input):
    mapping: dict[str, str] = Field(max_length=7)


class Download(Input):
    target: Literal["records", "case", "hits", "findings"]
    format: Literal["csv", "json", "pdf"]
    ids: list[str] = Field(default_factory=list, max_length=200)
    case_id: str = Field("", max_length=40)
    full: bool = False
