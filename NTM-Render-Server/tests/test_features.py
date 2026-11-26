from fastapi.testclient import TestClient
from app.main import app, settings
import app.database as database

def test_names_messages_and_files(tmp_path, monkeypatch):
    monkeypatch.setattr(settings,"admin_token","test-admin")
    monkeypatch.setattr(settings,"trusted_hosts","localhost,127.0.0.1,testserver")
    monkeypatch.setattr(settings,"database_path",str(tmp_path/"mesh.db"))
    monkeypatch.setattr(settings,"file_storage_dir",str(tmp_path/"files"))
    monkeypatch.setattr(settings,"max_file_size",1024*1024)
    database._db=None
    c=TestClient(app,base_url="http://localhost"); admin={"Authorization":"Bearer test-admin"}
    a=c.post('/api/v1/nodes',headers=admin,json={"name":"node-a","role":"worker"}).json()
    b=c.post('/api/v1/nodes',headers=admin,json={"name":"node-b","role":"worker"}).json()
    name=c.post('/api/v1/names',headers=admin,json={"name":"node-b.ntm","node_id":b['node']['id']})
    assert name.status_code==201
    resolved=c.get('/api/v1/names/node-b.ntm',headers={"X-Node-Token":a['node_token']})
    assert resolved.status_code==200 and resolved.json()['node_id']==b['node']['id']
    sent=c.post('/api/v1/messages',headers={"X-Node-Token":a['node_token']},json={"recipient_id":b['node']['id'],"payload":{"hello":"mesh"}})
    assert sent.status_code==202
    inbox=c.get('/api/v1/messages/inbox',headers={"X-Node-Token":b['node_token']})
    assert inbox.status_code==200 and inbox.json()['messages'][0]['payload']=={"hello":"mesh"}
    uploaded=c.put('/api/v1/files/report.txt',headers={"X-Node-Token":a['node_token']},content=b'ntm-test')
    assert uploaded.status_code==200 and uploaded.json()['sha256']
    downloaded=c.get('/api/v1/files/'+uploaded.json()['file_id'],headers={"X-Node-Token":a['node_token']})
    assert downloaded.content==b'ntm-test'
    stored=(tmp_path/"files"/(uploaded.json()['file_id']+".blob")).read_bytes()
    assert stored.startswith(b"NTMF1") and stored!=b'ntm-test'
    admin_upload=c.post('/api/v1/admin/files',headers={**admin,"X-Filename":"vault.txt"},content=b'admin-vault')
    assert admin_upload.status_code==201
    admin_download=c.get('/api/v1/admin/files/'+admin_upload.json()['file_id'],headers=admin)
    assert admin_download.content==b'admin-vault'
    database._db=None
