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
    monkeypatch.setenv('SOC_USERS_JSON',json.dumps({'analyst':{'password_hash':password_hash('test-password'),'role':'analyst'},'viewer':{'password_hash':password_hash('test-password'),'role':'viewer'},'admin':{'password_hash':password_hash('test-password'),'role':'admin'}}))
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
        assert client.post("/incidents",json={"title":"test","category":"test","severity":"high","analyst":"other"}).status_code==403
        assert client.patch(f"/incidents/{id}",json={"status":"resolved","analyst":"Demo analyst"}).status_code==403
        assert client.get(f"/incidents/{id}").json()["status"]=="open"
        assert client.patch(f"/incidents/{id}",json={"status":"resolved"}).json()["status"]=="resolved"
        token=client.post('/auth/login',json={'username':'admin','password':'test-password'}).json()['access_token']
        client.headers['Authorization']='Bearer '+token
        response=client.patch(f"/incidents/{id}",json={"status":"resolved","analyst":"Demo analyst"})
        assert response.status_code==200
        assert response.json()["analyst"]=="Demo analyst"
        assert len(client.get(f"/incidents/{id}/history").json())==3
        assert client.get("/statistics").json()["total"]==1
        assert client.get("/incidents/999").status_code==404
        assert client.post("/incidents",json={"title":"","category":"test","severity":"invalid"}).status_code==422
    engine.dispose()

def test_public_demo_permissions(monkeypatch):
    engine=create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    monkeypatch.setattr(app,"engine",engine)
    monkeypatch.setattr(app,"DEMO_READ_ONLY",True)
    with TestClient(app.app) as client:
        assert client.get("/statistics").json()["total"]==3
        incident=client.get("/incidents").json()[0]
        assert client.get(f"/incidents/{incident['id']}/history").status_code==200
        assert client.post("/auth/login",json={"username":"demo","password":"demo"}).status_code==403
        assert client.post("/incidents",json={"title":"test","category":"test","severity":"high"}).status_code==403
        assert client.patch(f"/incidents/{incident['id']}",json={"status":"resolved"}).status_code==403
        assert client.get("/statistics").json()["total"]==3
    engine.dispose()

def test_invalid_and_expired_tokens(monkeypatch):
    import jwt
    from datetime import datetime, timezone, timedelta
    monkeypatch.setattr(app,"DEMO_READ_ONLY",False)
    monkeypatch.setenv("SOC_JWT_SECRET","x"*40)
    monkeypatch.setenv("SOC_USERS_JSON",json.dumps({"viewer":{"role":"viewer"}}))
    now=datetime.now(timezone.utc)
    claims={"sub":"viewer","role":"viewer","aud":"soc-api","iat":now-timedelta(hours=1),"exp":now-timedelta(minutes=1)}
    expired=jwt.encode(claims,"x"*40,algorithm="HS256")
    with TestClient(app.app) as client:
        for token in ("invalid",expired):
            assert client.get("/incidents",headers={"Authorization":"Bearer "+token}).status_code==401


def test_malformed_user_configuration_fails_closed(monkeypatch):
    monkeypatch.setattr(app,"DEMO_READ_ONLY",False)
    monkeypatch.setenv("SOC_USERS_JSON","{not-valid-json")
    with TestClient(app.app) as client:
        response=client.post("/auth/login",json={"username":"analyst","password":"test-password"})
        assert response.status_code==401

    monkeypatch.setenv("SOC_USERS_JSON",json.dumps([]))
    with TestClient(app.app) as client:
        response=client.post("/auth/login",json={"username":"analyst","password":"test-password"})
        assert response.status_code==401


def test_login_requires_configured_jwt_secret(monkeypatch):
    monkeypatch.setattr(app,"DEMO_READ_ONLY",False)
    monkeypatch.setenv("SOC_USERS_JSON",json.dumps({"viewer":{"password_hash":password_hash("test-password"),"role":"viewer"}}))
    monkeypatch.delenv("SOC_JWT_SECRET",raising=False)
    with TestClient(app.app) as client:
        response=client.post("/auth/login",json={"username":"viewer","password":"test-password"})
        assert response.status_code==503
