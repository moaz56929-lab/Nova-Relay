from app.database import Database
from app.security import digest_secret

def test_node_lifecycle(tmp_path):
    db=Database(str(tmp_path/"test.db"))
    token="test-token"
    node={"id":"node-1","name":"worker-1","role":"worker","description":"",
          "labels":[],"metadata":{},"token_hash":digest_secret(token)}
    db.create_node(node)
    assert db.node_by_token_hash(digest_secret(token))["id"]=="node-1"
    db.heartbeat("node-1","127.0.0.1",{"agent":"test"})
    assert db.get_node("node-1")["last_seen"] is not None
    assert db.revoke_node("node-1") is True
    assert db.node_by_token_hash(digest_secret(token))["revoked"] is True
    assert db.revoke_node("node-1") is False
    assert any(e["action"]=="node.revoked" for e in db.events())
