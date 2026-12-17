# MAYUU CYBER

**Cybercrime reporting and investigation workspace** for authorized police teams, cybersecurity professionals and citizens.

## V1 foundation
- FastAPI backend with Argon2id authentication and short-lived JWTs
- PostgreSQL schema for organizations, memberships, citizen reports, cases, evidence, custody events and audit events
- Server-side organization authorization and PostgreSQL RLS baseline
- Citizen incident-report intake with a non-official complaint disclaimer
- Case dashboard with live API-backed counts
- Evidence upload with SHA-256 received-byte hash and initial custody event
- Docker Compose local development and root Dockerfile for cloud container deployment

## Run locally
```bash
cp .env.example .env
# Set unique POSTGRES_PASSWORD and JWT_SECRET (32+ random bytes)
docker compose up --build
```
Open http://localhost:8000. API docs: http://localhost:8000/docs. Health: http://localhost:8000/health.

## First use
1. Create an account in the dashboard.
2. Sign in and create an organization workspace.
3. Create cases and view live dashboard counts.
4. Citizen report intake is available at `POST /reports`.
5. Upload evidence through `POST /cases/{case_id}/evidence` with a Bearer token.

## Cloud deployment
Connect `mayuu-p/Mayuu_Cyber` to Railway (or another Docker host), deploy branch `main`, provision PostgreSQL, configure `DATABASE_URL`, `JWT_SECRET` and a persistent private evidence volume. Use a dedicated least-privilege database runtime role. Keep the database private. Configure HTTPS, backups and monitoring.

## Important
This is a V1 development foundation, **not production-certified forensic software**. Do not upload real victim data or evidence until MFA, institutional verification, rate limiting, private encrypted/versioned object storage, malware quarantine, signed/WORM audit anchoring, retention controls, backup restore tests, independent penetration testing and legal/privacy review are complete. A hash proves received-byte integrity only; it does not prove source authenticity or legal admissibility.

Live V1 dashboard: https://mayuu-cyber-api-production.up.railway.app/  
API documentation: https://mayuu-cyber-api-production.up.railway.app/docs  

See [System Architecture](docs/ARCHITECTURE.md), [API Reference](docs/API.md), [Security Model](docs/SECURITY.md) and [Product Roadmap](docs/ROADMAP.md).
