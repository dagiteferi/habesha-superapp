-- Identity: database schema (PostgreSQL). V1 matches docs/services/02-identity/schema.sql.

CREATE TABLE outbox_event (
  id uuid PRIMARY KEY,
  aggregate_id uuid NOT NULL,
  event_type text NOT NULL,
  payload jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  published_at timestamptz
);
CREATE INDEX ON outbox_event (created_at) WHERE published_at IS NULL;

CREATE TABLE inbox_message (
  event_id uuid PRIMARY KEY,
  event_type text NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE idempotency_record (
  caller text NOT NULL,
  key text NOT NULL,
  request_hash text NOT NULL,
  status int,
  response jsonb,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (caller, key)
);

CREATE TABLE audit_log (
  id uuid PRIMARY KEY,
  actor text NOT NULL,
  action text NOT NULL,
  target text,
  request_id text,
  result text NOT NULL,
  at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_account (
  user_id uuid PRIMARY KEY,
  phone_enc bytea NOT NULL,
  phone_hash text NOT NULL UNIQUE,
  party_ref uuid,
  kind text NOT NULL CHECK (kind IN ('customer','agent','merchant','staff')),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','locked','disabled')),
  failed_attempts int NOT NULL DEFAULT 0,
  locked_until timestamptz,
  language text NOT NULL DEFAULT 'am'
);

CREATE TABLE otp_challenge (
  id uuid PRIMARY KEY,
  phone_hash text NOT NULL,
  purpose text NOT NULL,
  code_hash text NOT NULL,
  attempts int NOT NULL DEFAULT 0,
  expires_at timestamptz NOT NULL,
  used_at timestamptz
);
CREATE INDEX ON otp_challenge (phone_hash, expires_at);

CREATE TABLE user_device (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES user_account(user_id),
  device_key text NOT NULL,
  name text,
  trusted_at timestamptz,
  revoked_at timestamptz,
  UNIQUE (user_id, device_key)
);

-- audit columns
ALTER TABLE user_account
  ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS created_by uuid,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS updated_by uuid;

ALTER TABLE otp_challenge
  ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS created_by uuid,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS updated_by uuid;

ALTER TABLE user_device
  ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS created_by uuid,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS updated_by uuid;
