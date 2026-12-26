CREATE TABLE IF NOT EXISTS dek (
  purpose text NOT NULL, version int NOT NULL, wrapped text NOT NULL, created_at timestamptz NOT NULL,
  PRIMARY KEY (purpose, version));
CREATE TABLE IF NOT EXISTS station_scope (station_id text PRIMARY KEY, city text NOT NULL);
CREATE TABLE IF NOT EXISTS subject (
  candidate_id uuid PRIMARY KEY, station_id text, status text NOT NULL, birth_ym text,
  retention_until timestamptz, created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL, anonymized_at timestamptz);
CREATE TABLE IF NOT EXISTS vault_item (
  token text PRIMARY KEY, type text NOT NULL, nonce bytea NOT NULL, ciphertext bytea NOT NULL, key_version int NOT NULL,
  candidate_id uuid, created_by text NOT NULL, created_at timestamptz NOT NULL);
CREATE INDEX IF NOT EXISTS vault_item_candidate ON vault_item (candidate_id);
CREATE TABLE IF NOT EXISTS consent (
  id uuid PRIMARY KEY, candidate_id uuid NOT NULL, version text NOT NULL, channel text NOT NULL,
  granted_at timestamptz NOT NULL, withdrawn_at timestamptz);
CREATE TABLE IF NOT EXISTS approval (
  id uuid PRIMARY KEY, kind text NOT NULL CHECK (kind IN ('detokenize', 'export')), target text NOT NULL, requester text NOT NULL,
  reason text NOT NULL, status text NOT NULL DEFAULT 'pending', decided_by text, expires_at timestamptz, created_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS rights_request (
  id uuid PRIMARY KEY, candidate_id uuid NOT NULL, kind text NOT NULL CHECK (kind IN ('view', 'correct', 'delete', 'copy')),
  field text, value_token text, status text NOT NULL DEFAULT 'open', created_at timestamptz NOT NULL, due_at timestamptz NOT NULL,
  completed_at timestamptz, handled_by text);
CREATE TABLE IF NOT EXISTS retention_rule (field text PRIMARY KEY, days int NOT NULL CHECK (days BETWEEN 1 AND 3650), action text NOT NULL CHECK (action IN ('delete', 'anonymize')));
INSERT INTO retention_rule VALUES ('subject', 90, 'anonymize'), ('transcript', 30, 'delete'), ('unbound', 7, 'delete') ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS deletion_log (
  id bigserial PRIMARY KEY, candidate_id uuid, fields text NOT NULL, action text NOT NULL, reason text NOT NULL, actor text NOT NULL, executed_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS alert_rule (action text PRIMARY KEY, threshold int NOT NULL CHECK (threshold > 0), window_minutes int NOT NULL CHECK (window_minutes BETWEEN 1 AND 1440));
INSERT INTO alert_rule VALUES ('vault.detokenize', 20, 10), ('export', 200, 60) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS alert (id bigserial PRIMARY KEY, actor text NOT NULL, action text NOT NULL, total int NOT NULL, window_minutes int NOT NULL, created_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS event_seen (id text PRIMARY KEY, received_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log (
  seq bigint PRIMARY KEY, at text NOT NULL, actor text NOT NULL, role text NOT NULL, action text NOT NULL, target text NOT NULL,
  result text NOT NULL, reason text NOT NULL, n int NOT NULL, detail text NOT NULL, prev_hash text NOT NULL, hash text NOT NULL);
CREATE INDEX IF NOT EXISTS audit_actor ON audit_log (actor, action, at);
CREATE OR REPLACE FUNCTION append_only() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '% 只允许追加', TG_TABLE_NAME; END $$;
CREATE OR REPLACE TRIGGER audit_no_change BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION append_only();
CREATE OR REPLACE TRIGGER deletion_no_change BEFORE UPDATE OR DELETE OR TRUNCATE ON deletion_log FOR EACH STATEMENT EXECUTE FUNCTION append_only();
