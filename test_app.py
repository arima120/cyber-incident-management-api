from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool
import app
import json
from auth import password_hash

def test_incident_lifecycle(monkeypatch):
    engine=create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    monkeypatch.setattr(app,"engine",engine)
    monkeypatch.setattr(app,'DEMO_READ_ONLY',False)
    monkeypatch.setenv('SOC_JWT_SECRET','x'*40)
    monkeypatch.setenv('SOC_USERS_JSON',json.dumps({'analyst':{'password_hash':password_hash('test-password'),'role':'analyst'},'viewer':{'password_hash':password_hash('test-password'),'role':'viewer'}}))
    with TestClient(app.app) as client:
        assert client.get('/incidents').status_code==401
        assert client.post('/auth/login',json={'username':'analyst','password':'wrong'}).status_code==401
        token=client.post('/auth/login',json={'username':'viewer','password':'test-password'}).json()['access_token']
        client.headers['Authorization']='Bearer '+token
        assert client.get('/incidents').status_code==200
        assert client.post('/incidents',json={'title':'test','category':'test','severity':'high'}).status_code==403
        token=client.post('/auth/login',json={'username':'analyst','password':'test-password'}).json()['access_token']
        client.headers['Authorization']='Bearer '+token
        assert client.get("/health").status_code==200
        response=client.post("/incidents",json={"title":"Synthetic login alert","category":"authentication","severity":"high"})
        assert response.status_code==201
        id=response.json()["id"]
        assert client.get("/incidents",params={"severity":"high"}).json()[0]["id"]==id
        assert client.patch(f"/incidents/{id}",json={"status":"resolved","analyst":"Demo analyst"}).json()["status"]=="resolved"
        assert len(client.get(f"/incidents/{id}/history").json())==2
        assert client.get("/statistics").json()["total"]==1
        assert client.get("/incidents/999").status_code==404
        assert client.post("/incidents",json={"title":"","category":"test","severity":"invalid"}).status_code==422
    engine.dispose()
