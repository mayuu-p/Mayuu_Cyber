# Security model and release gates

## Roles
org_admin, supervisor, investigator, analyst and viewer. The initial API implements membership checks and limits case creation/status changes to admin, supervisor and investigator roles.

## Trust boundaries
Public incident intake → API validation/abuse controls → authenticated identity → organization membership → case/evidence access → database/private evidence storage → isolated analysis workers.

## Implemented baseline
- Argon2id password hashing and short-lived signed JWTs.
- Server-side organization membership checks.
- PostgreSQL RLS baseline on cases, evidence and custody events.
- Random evidence storage keys, upload size cap, non-executable file storage and SHA-256 received-byte hash.
- Application audit and initial custody event records.

## Known limitations
- No MFA, email verification, recovery, rate limiting, malware scanning, KMS key management, signed audit anchoring, secure evidence download/export or certified forensic procedure yet.
- Superusers and BYPASSRLS roles bypass RLS. Production must use a dedicated least-privilege runtime DB role and test RLS under that exact role.
- Local evidence volume is not a production evidence vault.
- SHA-256 does not prove creator, origin, collection time, truth or legal admissibility.
- Browser token storage is a starter compromise; production should use a hardened BFF with HttpOnly/Secure/SameSite cookies and CSRF protection.
- Public report intake needs rate limits, abuse monitoring, clear privacy notice and retention policy before public launch.

## Release blockers
Do not onboard real victims, police units or sensitive evidence until these controls are implemented, tested and independently reviewed. Obtain applicable Indian privacy/legal review and institutional authorization.
