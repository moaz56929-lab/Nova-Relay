from __future__ import annotations
import re
from .client import MeshClient

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

def validate_ntm_name(name: str) -> str:
    value = name.strip().lower().rstrip(".")
    if not value.endswith(".ntm") or len(value) > 253:
        raise ValueError("Name must be a fully-qualified name in the .ntm namespace")
    labels = value[:-4].split(".")
    if not labels or any(not _LABEL.fullmatch(label) for label in labels):
        raise ValueError("Invalid NTM name label")
    return value

class NTMResolver:
    """Application-level resolver; does not modify operating-system DNS."""
    def __init__(self, client: MeshClient): self.client = client
    async def resolve(self, name: str) -> dict:
        return await self.client.resolve(validate_ntm_name(name))
