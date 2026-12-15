import os
from datetime import datetime, timezone
from enum import Enum
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Query, Depends
from auth import authenticate, token_for, current_user, writer, bearer
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, String, Text, ForeignKey, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, Session

url = os.getenv("DATABASE_URL", "sqlite:///./incidents.db")
if url.startswith("postgresql://"):
    url = url.replace("postgresql://", "postgresql+psycopg://", 1)
DEMO_READ_ONLY = os.getenv("DEMO_READ_ONLY", "false").lower() == "true"
engine = create_engine(url)
class Base(DeclarativeBase):
    pass
class Severity(str, Enum):
    low="low"
    medium="medium"
    high="high"
    critical="critical"
class Status(str, Enum):
    open="open"
    investigating="investigating"
    resolved="resolved"
class Incident(Base):
    __tablename__="incidents"
    id: Mapped[int]=mapped_column(primary_key=True)
    title: Mapped[str]=mapped_column(String(200))
    category: Mapped[str]=mapped_column(String(80))
    severity: Mapped[str]=mapped_column(String(20))
    status: Mapped[str]=mapped_column(String(20), default="open")
    analyst: Mapped[str | None]=mapped_column(String(100))
class History(Base):
    __tablename__="history"
    id: Mapped[int]=mapped_column(primary_key=True)
    incident_id: Mapped[int]=mapped_column(ForeignKey("incidents.id"))
    action: Mapped[str]=mapped_column(Text)
    timestamp: Mapped[str]=mapped_column(String(40))
class Create(BaseModel):
    title: str=Field(min_length=1,max_length=200)
    category: str=Field(min_length=1,max_length=80)
    severity: Severity
    analyst: str | None=Field(default=None,max_length=100)
class Update(BaseModel):
    status: Status
    analyst: str | None=Field(default=None,max_length=100)
@asynccontextmanager
async def lifespan(app):
    Base.metadata.create_all(engine)
    if DEMO_READ_ONLY:
        with Session(engine) as db:
            if db.scalar(select(Incident.id).limit(1)) is None:
                for title, category, severity in [("Repeated failed logins", "authentication", "high"), ("Suspicious phishing email", "email", "medium"), ("Endpoint malware alert", "endpoint", "critical")]:
                    incident = Incident(title=title, category=category, severity=severity, status="open", analyst="Demo Analyst")
                    db.add(incident)
                    db.flush()
                    record(db, incident, "synthetic demo incident created")
                db.commit()
    yield
app=FastAPI(title="Cyber Incident Management API", lifespan=lifespan)
def serialize(i):
    return {k:getattr(i,k) for k in ("id","title","category","severity","status","analyst")}
def record(db,i,action):
    db.add(History(incident_id=i.id,action=action,timestamp=datetime.now(timezone.utc).isoformat()))
class Login(BaseModel):
    username: str=Field(min_length=1,max_length=100)
    password: str=Field(min_length=1,max_length=256)

def read_access(credentials=Depends(bearer)):
    if DEMO_READ_ONLY:
        return None
    return current_user(credentials)

def write_access(credentials=Depends(bearer)):
    if DEMO_READ_ONLY:
        raise HTTPException(403,"Public demo is read-only")
    return writer(current_user(credentials))

@app.post("/auth/login")
def login(data:Login):
    if DEMO_READ_ONLY:
        raise HTTPException(403,"Public demo is read-only")
    user=authenticate(data.username,data.password)
    if not user:
        raise HTTPException(401,"Invalid credentials")
    return {"access_token":token_for(user),"token_type":"bearer"}

@app.get("/health")
def health():
    return {"status":"ok"}
@app.post("/incidents",status_code=201)
def create(data:Create,user=Depends(write_access)):
    if DEMO_READ_ONLY:
        raise HTTPException(403, "Public demo is read-only")
    if user["role"] == "analyst" and data.analyst not in (None,user["sub"]):
        raise HTTPException(403,"Analysts may only create unassigned or self-assigned incidents")
    with Session(engine) as db:
        i=Incident(**data.model_dump(mode="json"),status="open")
        db.add(i)
        db.flush()
        record(db,i,f"created by {user['sub']}")
        db.commit()
        return serialize(i)
@app.get("/incidents")
def list_incidents(severity:Severity|None=None,status:Status|None=None,limit:int=Query(100,ge=1,le=500),user=Depends(read_access)):
    with Session(engine) as db:
        q=select(Incident).order_by(Incident.id)
        if severity: q=q.where(Incident.severity==severity.value)
        if status: q=q.where(Incident.status==status.value)
        return [serialize(i) for i in db.scalars(q.limit(limit))]
@app.get("/statistics")
def statistics(user=Depends(read_access)):
    with Session(engine) as db:
        rows=list(db.scalars(select(Incident)))
        return {"total":len(rows),"by_status":{s.value:sum(i.status==s.value for i in rows) for s in Status},"by_severity":{s.value:sum(i.severity==s.value for i in rows) for s in Severity}}
def get_incident(db,id):
    i=db.get(Incident,id)
    if i is None: raise HTTPException(404,"Incident not found")
    return i
@app.get("/incidents/{id}")
def detail(id:int,user=Depends(read_access)):
    with Session(engine) as db: return serialize(get_incident(db,id))
@app.patch("/incidents/{id}")
def update(id:int,data:Update,user=Depends(write_access)):
    if DEMO_READ_ONLY:
        raise HTTPException(403, "Public demo is read-only")
    with Session(engine) as db:
        i=get_incident(db,id)
        old=i.status
        old_analyst=i.analyst
        if "analyst" in data.model_fields_set and data.analyst != old_analyst and user["role"] != "admin":
            raise HTTPException(403,"Only administrators can reassign incidents")
        i.status=data.status.value
        if "analyst" in data.model_fields_set: i.analyst=data.analyst
        record(db,i,f"actor: {user['sub']}; status: {old} -> {i.status}; analyst: {old_analyst} -> {i.analyst}")
        db.commit()
        return serialize(i)
@app.get("/incidents/{id}/history")
def history(id:int,user=Depends(read_access)):
    with Session(engine) as db:
        get_incident(db,id)
        return [{"action":h.action,"timestamp":h.timestamp} for h in db.scalars(select(History).where(History.incident_id==id).order_by(History.id))]

# Serve the compiled dashboard when present (Docker build).
from pathlib import Path
from fastapi.staticfiles import StaticFiles
frontend = Path(__file__).with_name("frontend_dist")
if frontend.is_dir():
    app.mount("/", StaticFiles(directory=frontend, html=True), name="dashboard")
