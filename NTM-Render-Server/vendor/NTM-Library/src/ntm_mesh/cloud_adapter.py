"""Provider-neutral runtime adapter contract and capability registry.

Lifecycle methods intentionally return unsupported unless a real provider adapter is
registered with credentials and a provider API implementation. No shell fallback.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Protocol

@dataclass
class RuntimeCapabilities:
    provider: str
    runtime: str
    capabilities: list[str]
    lifecycle_supported: bool = False
    checkpoint_supported: bool = False
    transfer_supported: bool = False

class RuntimeAdapter(Protocol):
    provider: str
    def discover(self, metadata: dict) -> RuntimeCapabilities: ...
    def perform(self, action: str, resource_id: str, payload: dict | None = None) -> dict: ...

class MetadataAdapter:
    def __init__(self, provider: str): self.provider=provider
    def discover(self, metadata: dict) -> RuntimeCapabilities:
        caps=metadata.get("capabilities", [])
        return RuntimeCapabilities(self.provider,str(metadata.get("runtime","unknown")),list(caps),False,False,False)
    def perform(self, action: str, resource_id: str, payload: dict | None=None) -> dict:
        return {"ok":False,"provider":self.provider,"action":action,"resource_id":resource_id,
                "error":"provider lifecycle adapter is not configured; metadata-only adapter refuses to perform actions"}

class AdapterRegistry:
    def __init__(self): self._adapters={}
    def register(self, adapter: RuntimeAdapter): self._adapters[adapter.provider.lower()]=adapter
    def get(self, provider: str) -> RuntimeAdapter: return self._adapters.get(provider.lower(),MetadataAdapter(provider.lower() or "unknown"))
    def discover(self, provider: str, metadata: dict) -> RuntimeCapabilities: return self.get(provider).discover(metadata)
    def providers(self) -> list[str]: return sorted(self._adapters)

registry=AdapterRegistry()
for _provider in ("kaggle","colab","notebook","docker","vps","local","unknown"):
    registry.register(MetadataAdapter(_provider))
