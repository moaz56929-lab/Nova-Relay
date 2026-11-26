from ...core.runtime import Branch
from .client import MeshClient

class CommunicationBranch(Branch):
    name = "communication"
    version = "0.1.0"
    release_details = "الإصدار الأول: اتصال HTTP غير متزامن، فحص صحة الخادم، وإرسال heartbeat."

    def __init__(self, base_url: str, node_token: str):
        self.base_url, self.node_token = base_url, node_token
        self.client: MeshClient | None = None
    async def initialize(self, core):
        self.client = MeshClient(self.base_url, self.node_token)
        await self.client.health()
    async def start(self):
        if self.client is None: raise RuntimeError("Branch is not initialized")
        await self.client.heartbeat({"branch":"communication"})
    async def stop(self):
        if self.client: await self.client.close(); self.client = None
    async def health(self):
        return {"ok": self.client is not None, "server": self.base_url}
