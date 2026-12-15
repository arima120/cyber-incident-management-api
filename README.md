# Cyber Incident Management 2.0

Full-stack educational SOC incident tracking prototype built with React, Vite, FastAPI, SQLAlchemy, PostgreSQL and Docker.

[![Tests](https://github.com/arima120/cyber-incident-management-api/actions/workflows/tests.yml/badge.svg)](https://github.com/arima120/cyber-incident-management-api/actions/workflows/tests.yml)

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Swagger-85EA2D)](https://cyber-incident-management-api-rbkq.onrender.com/docs)

Public demo: read-only, synthetic data. Free hosting may take time to wake up; the current database expires January 14, 2027.

## Interactive dashboard

[Open the dashboard](https://cyber-incident-management-api-rbkq.onrender.com/)

- Live dashboard: read-only API data, statistics, search, filters and incident history.
- Interactive simulation: browser-memory incident creation, status changes, history, JSON alert import from [Security Log Analyzer](https://github.com/arima120/security-log-analyzer), and JSON report export.
- Simulation changes never reach PostgreSQL and disappear when switching modes or refreshing.
- Import accepts synthetic alert arrays with `rule`, `ip` and `severity` fields (maximum 500 alerts and 1 MB).

## Features

- Create incidents with severity, category and optional analyst.
- Filter incidents by severity and status.
- Update status and analyst assignment.
- Record a timestamped change history.
- Retrieve aggregate statistics.
- Validate requests and expose interactive OpenAPI documentation.

## Architecture

```mermaid
flowchart TD
    A[React dashboard / Swagger UI] --> B[FastAPI + Pydantic]
    A --> E[Browser-only simulation]
    B --> C[SQLAlchemy]
    C --> D[(PostgreSQL)]
```

## Run locally with Docker

```bash
docker compose up --build
```

Open http://localhost:8000/ for the compiled dashboard and http://localhost:8000/docs for interactive Swagger documentation.

Alternatively, with Python 3.12:

```bash
pip install -r requirements.txt
uvicorn app:app --reload
```

The Python-only setup defaults to SQLite and does not compile the frontend. Docker Compose uses PostgreSQL.

## Private authentication

Set `SOC_JWT_SECRET` to a randomly generated secret of at least 32 characters and `SOC_USERS_JSON` to a JSON object mapping usernames to password hashes and roles. Generate hashes locally using `auth.password_hash` with a securely entered password. Never commit credentials. Private mode is the default; set these variables in the process environment (or pass them explicitly into the Docker container).

POST /auth/login accepts username and password and returns a 30-minute bearer token. Use Swagger Authorize or the private dashboard sign-in. Admin and analyst can write; viewer can only read. Administrators can assign and reassign incidents. Analysts can create unassigned or self-assigned incidents and update status, but cannot change existing assignments. Viewers cannot mutate incidents. These are role-level controls, not per-incident access restrictions. The frontend supports authenticated reads; mutations are available via the API. Tokens are held in browser memory only.

## API endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | /health | Basic liveness |
| POST | /incidents | Create incident |
| GET | /incidents | List and filter |
| GET | /incidents/{id} | Retrieve incident |
| PATCH | /incidents/{id} | Update status and analyst |
| GET | /incidents/{id}/history | Change history |
| GET | /statistics | Aggregate counts |

Example request:

```json
{"title":"Synthetic login alert","category":"authentication","severity":"high","analyst":"Demo analyst"}
```

## Testing

Run `pytest -q`. The automated lifecycle test uses an isolated SQLite database. PostgreSQL integration and container deployment require separate verification.

## Scope and limitations

Educational prototype developed with AI assistance. Use synthetic data only. Basic JWT authentication and role checks are implemented for private mode. No user administration, login rate limiting, production-grade audit integrity, database migrations or production security hardening. For a public deployment, set `DEMO_READ_ONLY=true` to disable mutations and seed three synthetic incidents at startup. The Compose credentials are local demonstration values, not production secrets. Do not expose this service publicly with real incident data.

## License

MIT (see LICENSE).

## Application preview

### SOC Toolkit dashboard
![Dashboard](incident-dashboard.png)

### Interactive simulation
![Simulation](incident-simulation.png)

### SOC alert import
![Imported alerts](incident-soc-import.png)


### Swagger UI

![Swagger API overview](api-swagger.png)

### Incident listing

![Successful incident listing response](api-incidents.png)

### Incident statistics

![Successful statistics response](api-statistics.png)
