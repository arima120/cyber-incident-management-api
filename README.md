# Cyber Incident Management API

Educational SOC incident tracking prototype built with FastAPI, SQLAlchemy, PostgreSQL and Docker.

[![Tests](https://github.com/arima120/cyber-incident-management-api/actions/workflows/tests.yml/badge.svg)](https://github.com/arima120/cyber-incident-management-api/actions/workflows/tests.yml)

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Swagger-85EA2D)](https://cyber-incident-management-api-rbkq.onrender.com/docs)

Public demo: read-only, synthetic data. Free hosting may take time to wake up; the current database expires January 14, 2027.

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
    A[Swagger UI / HTTP client] --> B[FastAPI + Pydantic]
    B --> C[SQLAlchemy]
    C --> D[(PostgreSQL)]
```

## Run locally with Docker

```bash
docker compose up --build
```

Open http://localhost:8000/docs for interactive Swagger documentation.

Alternatively, with Python 3.12:

```bash
pip install -r requirements.txt
uvicorn app:app --reload
```

The Python-only setup defaults to SQLite. Docker Compose uses PostgreSQL.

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

Educational prototype developed with AI assistance. Use synthetic data only. No authentication, authorization, production-grade audit integrity, database migrations or production security hardening. For a public deployment, set `DEMO_READ_ONLY=true` to disable mutations and seed three synthetic incidents at startup. The Compose credentials are local demonstration values, not production secrets. Do not expose this service publicly with real incident data.

## License

MIT (see LICENSE).

## Application preview

### Swagger UI

![Swagger API overview](api-swagger.png)

### Incident listing

![Successful incident listing response](api-incidents.png)

### Incident statistics

![Successful statistics response](api-statistics.png)
