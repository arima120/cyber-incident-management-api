from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool
import app

def test_incident_lifecycle(monkeypatch):
    engine=create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    monkeypatch.setattr(app,"engine",engine)
    with TestClient(app.app) as client:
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
