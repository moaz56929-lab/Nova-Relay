from __future__ import annotations
import httpx
from typing import Any

class MeshClient:
    """Async authenticated client for an NTM Mesh server."""
    def __init__(self, base_url: str, node_token: str, *, timeout: float = 10.0):
        if not base_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise ValueError("HTTPS is required except for loopback development")
        self.base_url = base_url.rstrip("/")
        self._client = httpx.AsyncClient(base_url=self.base_url, timeout=timeout,
                                         headers={"X-Node-Token": node_token})
    async def close(self): await self._client.aclose()
    async def __aenter__(self): return self
    async def __aexit__(self, *_): await self.close()
    async def health(self) -> dict[str, Any]:
        r = await self._client.get("/health"); r.raise_for_status(); return r.json()
    async def heartbeat(self, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
        r = await self._client.post("/api/v1/nodes/heartbeat", json={"metadata": metadata or {}})
        r.raise_for_status(); return r.json()
    async def resolve(self, name: str) -> dict[str, Any]:
        r = await self._client.get(f"/api/v1/names/{name}"); r.raise_for_status(); return r.json()
    async def send_message(self, recipient_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        r = await self._client.post("/api/v1/messages", json={"recipient_id":recipient_id,"payload":payload})
        r.raise_for_status(); return r.json()
    async def inbox(self, limit: int = 50) -> dict[str, Any]:
        r = await self._client.get("/api/v1/messages/inbox", params={"limit":limit})
        r.raise_for_status(); return r.json()
