CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE IF NOT EXISTS users (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email text NOT NULL UNIQUE,
 full_name text NOT NULL, password_hash text NOT NULL, active boolean NOT NULL DEFAULT true,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS organizations (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('professional','business','institution','police')),
 created_by uuid NOT NULL REFERENCES users(id), created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS memberships (
 organization_id uuid NOT NULL REFERENCES organizations(id), user_id uuid NOT NULL REFERENCES users(id),
 role text NOT NULL CHECK(role IN ('org_admin','supervisor','investigator','analyst','viewer')),
 active boolean NOT NULL DEFAULT true, PRIMARY KEY(organization_id,user_id)
);
CREATE TABLE IF NOT EXISTS reports (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), reference text NOT NULL UNIQUE, category text NOT NULL,
 description text NOT NULL, contact_email text, status text NOT NULL DEFAULT 'submitted',
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS cases (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), reference text NOT NULL UNIQUE,
 organization_id uuid NOT NULL REFERENCES organizations(id), report_id uuid REFERENCES reports(id),
 title text NOT NULL, summary text NOT NULL DEFAULT '',
 status text NOT NULL DEFAULT 'open' CHECK(status IN ('open','in_review','contained','closed')),
 priority text NOT NULL DEFAULT 'medium' CHECK(priority IN ('low','medium','high','critical')),
 created_by uuid NOT NULL REFERENCES users(id), created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cases_org_created_idx ON cases(organization_id,created_at DESC);
CREATE TABLE IF NOT EXISTS evidence (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), case_id uuid NOT NULL REFERENCES cases(id),
 uploaded_by uuid NOT NULL REFERENCES users(id), original_name text NOT NULL, storage_key text NOT NULL UNIQUE,
 media_type text NOT NULL, size_bytes bigint NOT NULL, sha256 char(64) NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS custody_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), evidence_id uuid NOT NULL REFERENCES evidence(id),
 actor_id uuid NOT NULL REFERENCES users(id), action text NOT NULL, event_hash char(64) NOT NULL,
 note text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS audit_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), organization_id uuid REFERENCES organizations(id),
 actor_id uuid REFERENCES users(id), action text NOT NULL, object_type text NOT NULL,
 object_id text NOT NULL, details jsonb NOT NULL DEFAULT '{}'::jsonb, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_org_time_idx ON audit_events(organization_id,created_at DESC);
-- Defense-in-depth RLS; production runtime role must not be superuser or BYPASSRLS.
ALTER TABLE cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE cases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS cases_org_scope ON cases;
CREATE POLICY cases_org_scope ON cases USING (organization_id::text=current_setting('app.org_id',true))
 WITH CHECK (organization_id::text=current_setting('app.org_id',true));
ALTER TABLE evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS evidence_org_scope ON evidence;
CREATE POLICY evidence_org_scope ON evidence USING (EXISTS(
 SELECT 1 FROM cases c WHERE c.id=case_id AND c.organization_id::text=current_setting('app.org_id',true)))
 WITH CHECK (EXISTS(SELECT 1 FROM cases c WHERE c.id=case_id AND c.organization_id::text=current_setting('app.org_id',true)));
ALTER TABLE custody_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE custody_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS custody_org_scope ON custody_events;
CREATE POLICY custody_org_scope ON custody_events USING (EXISTS(
 SELECT 1 FROM evidence e JOIN cases c ON c.id=e.case_id WHERE e.id=evidence_id
 AND c.organization_id::text=current_setting('app.org_id',true)))
 WITH CHECK (EXISTS(SELECT 1 FROM evidence e JOIN cases c ON c.id=e.case_id WHERE e.id=evidence_id
 AND c.organization_id::text=current_setting('app.org_id',true)));


-- Shared records powering the ten specialized product modules.
CREATE TABLE IF NOT EXISTS module_records (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 organization_id uuid NOT NULL REFERENCES organizations(id),
 module_key text NOT NULL CHECK(module_key IN (
  'case_management','banking_fraud','phishing','digital_forensics','scam_intelligence',
  'ransomware','social_profiles','deepfake','online_harassment','business_security'
 )),
 title text NOT NULL,
 payload jsonb NOT NULL DEFAULT '{}'::jsonb,
 status text NOT NULL DEFAULT 'open' CHECK(status IN ('open','in_progress','resolved','archived')),
 created_by uuid NOT NULL REFERENCES users(id),
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS module_records_org_key_created_idx ON module_records(organization_id,module_key,created_at DESC);
ALTER TABLE module_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE module_records FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS module_records_org_scope ON module_records;
CREATE POLICY module_records_org_scope ON module_records
 USING (organization_id::text=current_setting('app.org_id',true))
 WITH CHECK (organization_id::text=current_setting('app.org_id',true));
