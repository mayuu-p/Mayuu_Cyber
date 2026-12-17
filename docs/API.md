# API reference

OpenAPI UI: `/docs`

## Public
- `GET /health`
- `POST /reports` — citizen/platform incident intake. Response is not an official complaint/FIR.

## Authentication
- `POST /auth/register`
- `POST /auth/login`
- `GET /me`

## Organizations
- `POST /organizations` — self-service professional/business workspace only
- `GET /organizations`

## Cases
- `POST /cases`
- `GET /cases?organization_id=<uuid>`
- `GET /cases/{case_id}`
- `GET /cases/{case_id}/evidence`
- `PATCH /cases/{case_id}/status`
- `GET /dashboard/summary?organization_id=<uuid>`

## Evidence
- `POST /cases/{case_id}/evidence` — multipart upload
- `GET /evidence/{evidence_id}/custody`
- `POST /evidence/{evidence_id}/verify`

## Audit
- `GET /audit/events?organization_id=<uuid>` — org_admin and supervisor

Authenticated endpoints require `Authorization: Bearer <access_token>`.
