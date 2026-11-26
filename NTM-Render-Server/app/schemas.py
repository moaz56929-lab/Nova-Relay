from pydantic import BaseModel, Field, ConfigDict
from typing import Any

class NodeCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=80, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
    role: str = Field(default="worker", min_length=2, max_length=40)
    description: str = Field(default="", max_length=500)
    labels: list[str] = Field(default_factory=list, max_length=30)
    metadata: dict[str, Any] = Field(default_factory=dict)

class NodeUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=2, max_length=80, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
    role: str | None = Field(default=None, min_length=2, max_length=40)
    description: str | None = Field(default=None, max_length=500)
    labels: list[str] | None = Field(default=None, max_length=30)
    metadata: dict[str, Any] | None = None

class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    metadata: dict[str, Any] = Field(default_factory=dict)
