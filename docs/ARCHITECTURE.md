# System architecture

## Deployment shape
V1 is a modular monolith: one FastAPI service serves the dashboard and JSON API, backed by Railway PostgreSQL and a persistent private evidence volume. This keeps the first deployment small while preserving module boundaries. Split the API, public intake, background workers and evidence service only when load and isolation requirements justify it.

## Modules
1. Identity and access: registration, login, JWT sessions, organization membership and role checks.
2. Citizen intake: structured incident report submission and reference generation. This does not file an official complaint.
3. Case management: case creation, priority, lifecycle status, organization scoping and dashboard summaries.
4. Evidence vault: upload, random storage key, size cap, SHA-256 receipt hash, custody event and later integrity verification.
5. Audit: organization-scoped records for security-relevant actions.
6. Platform operations: Docker image, environment configuration, database bootstrap, private persistent storage and health endpoint.

## Main workflows

### Citizen report
Citizen submits category, narrative and optional contact email → API validates fields → report reference is created → response clearly states it is only a platform reference. A verified organization must review and separately decide whether to create a case. V1 does not yet implement report triage/conversion.

### Investigation case
Investigator signs in → creates an organization workspace (or is later invited to one) → creates a case → dashboard reads counts and recent cases → authorized members update status. Every case query checks active membership server-side and sets transaction-local organization context for RLS.

### Evidence intake
Authorized member opens a case → uploads a file → API enforces size limit, assigns random storage key and computes SHA-256 while streaming → stores bytes outside web root → writes evidence metadata, initial custody event and audit event. Later integrity check recomputes the digest. This is not a certified forensic acquisition workflow.

## Data model
- users: identities and password hashes
- organizations: independent tenant workspaces
- memberships: user-to-organization relationship and role
- reports: public intake submissions
- cases: organization-scoped investigation records
- evidence: file metadata, storage key, size and receipt digest
- custody_events: append-oriented evidence handling events
- audit_events: organization-level action history

## Authorization model
Default deny. Public access is limited to report submission and health. All other application data requires a valid token and active organization membership. Case/evidence/custody tables also use PostgreSQL RLS. The startup bootstrap creates a dedicated non-superuser runtime role, grants only required table permissions, and connects the API using that role. RLS is defense in depth; application checks remain mandatory.

## Planned expansion
V1.1 adds MFA, invite-only institutional onboarding, private object storage with KMS/versioning, malware quarantine, signed audit anchoring, retention and rate limits. V2 adds analyst workflows, timelines, source-linked OSINT and financial-fraud case packs. V3 adds institution-authorized integrations and multi-region resilience.
