"""NTM Mesh node agent. Uses the installable NTM communication branch."""
import asyncio, logging, os, platform, signal, socket
from ntm_mesh import MeshClient

BASE_URL=os.environ["NTM_SERVER_URL"].rstrip("/")
TOKEN=os.environ["NTM_NODE_TOKEN"]
INTERVAL=max(15,int(os.getenv("NTM_HEARTBEAT_INTERVAL","30")))
STOP=asyncio.Event()

def _stop(*_):
    try: STOP.set()
    except RuntimeError: pass

async def run():
    if not BASE_URL.startswith(("https://","http://127.0.0.1","http://localhost")):
        raise SystemExit("Use HTTPS for non-local NTM_SERVER_URL")
    metadata={"hostname":socket.gethostname(),"platform":platform.platform(),
              "python":platform.python_version(),"agent_version":"0.2.0"}
    delay=2
    async with MeshClient(BASE_URL,TOKEN,timeout=10) as client:
        while not STOP.is_set():
            try:
                await client.heartbeat(metadata); delay=2
                logging.info("Heartbeat accepted")
            except Exception as exc:
                logging.warning("Server unavailable (%s); retrying in %ss",type(exc).__name__,delay)
            try: await asyncio.wait_for(STOP.wait(),timeout=INTERVAL if delay==2 else delay)
            except asyncio.TimeoutError: pass
            delay=min(delay*2,60)

def main():
    logging.basicConfig(level=os.getenv("NTM_LOG_LEVEL","INFO"))
    loop=asyncio.new_event_loop(); asyncio.set_event_loop(loop)
    for sig in (signal.SIGINT,signal.SIGTERM): loop.add_signal_handler(sig,_stop)
    try: loop.run_until_complete(run())
    finally: loop.run_until_complete(loop.shutdown_asyncgens()); loop.close()
if __name__=="__main__": main()
