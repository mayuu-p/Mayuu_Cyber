# MAYUU CYBER product roadmap

## Product boundaries
A case-management and evidence-coordination product for authorized police teams, cybersecurity professionals and citizens. It is not an emergency service, official police portal, attribution engine or substitute for official reporting channels.

## V1 foundation in this repository
- Accounts, organization workspaces and organization roles
- Citizen incident-report intake with non-official complaint disclaimer
- Case creation, status workflow and live dashboard counts
- Evidence upload, SHA-256 received-byte hash and initial custody event
- Audit records, PostgreSQL schema and RLS baseline
- Docker local development and cloud container entry point

## V1.1 — security and pilot readiness
- Invite-only organization onboarding and verified institutional identity
- MFA, verified email, recovery, session revocation and device history
- Formal RBAC matrix, assignment and supervisor approval workflows
- Private object storage, KMS envelope encryption, versioning and legal holds
- Malware scanning/quarantine and isolated file-processing workers
- Evidence manifests, custody transfers, export packages and integrity verification
- Rate limits, abuse prevention and privacy/retention controls for public intake
- Signed append-only audit stream with external/WORM anchoring
- Backup restore drills, incident response, independent penetration test and legal review

## V2 — investigation workflows
- Case timeline, tasks, notes, collaboration and supervisor review
- Evidence tagging, deduplication, provenance and report generation
- Financial-fraud workflow: transaction timeline, UTR/reference and victim-supplied documents
- Phishing/impersonation workflow: URLs, domains, email headers and screenshots
- Lawful OSINT workspace with source citations and analyst review
- IOC enrichment from vetted feeds with confidence, freshness and provenance
- Search, filters, SLA and workload reporting

## V3 — integrations and scale
- Institutional integrations only under written authorization and agreements
- Bank/telco/platform request tracking and disclosure audit
- Multi-region deployment, tenant isolation review and disaster recovery
- Scoped API keys, partner portal and webhooks
- Localization, accessibility and formal security assurance

## Non-goals
No credential theft, covert access, unauthorized account takeover, exploit automation, mass scraping, deanonymization, automated suspect accusations or malware execution in the API process.
