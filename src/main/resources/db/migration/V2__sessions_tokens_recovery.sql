-- Expand user_account for staff accounts (email encrypted + keyed hash), multi-tenant readiness,
-- sessions, refresh token rotation/reuse detection, revocations, OTP tokens, recovery, and outbox metadata.

ALTER TABLE user_account
  ADD COLUMN IF NOT EXISTS tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
  ADD COLUMN IF NOT EXISTS email_enc bytea,
  ADD COLUMN IF NOT EXISTS email_hash text,
  ADD COLUMN IF NOT EXISTS keycloak_realm text NOT NULL DEFAULT 'superapp-customers',
  ADD COLUMN IF NOT EXISTS keycloak_subject text,
  ADD CONSTRAINT user_account_language_check CHECK (language IN ('am', 'om', 'en'));

-- Allow staff accounts to exist without a phone number if created by email only.
ALTER TABLE user_account ALTER COLUMN phone_enc DROP NOT NULL;
ALTER TABLE user_account ALTER COLUMN phone_hash DROP NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS user_account_email_hash_uq
  ON user_account (email_hash) WHERE email_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS user_account_party_ref_idx
  ON user_account (party_ref) WHERE party_ref IS NOT NULL;

ALTER TABLE otp_challenge
  ADD COLUMN IF NOT EXISTS device_key text,
  ADD CONSTRAINT otp_challenge_purpose_check CHECK (purpose IN ('register', 'login', 'pin_reset', 'device'));

CREATE TABLE otp_token (
  token_hash text PRIMARY KEY,
  challenge_id uuid NOT NULL REFERENCES otp_challenge(id),
  phone_hash text NOT NULL,
  purpose text NOT NULL CHECK (purpose IN ('register', 'login', 'pin_reset', 'device')),
  device_key text,
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid
);
CREATE INDEX otp_token_phone_purpose_idx ON otp_token (phone_hash, purpose, expires_at);

CREATE TABLE user_session (
  session_id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES user_account(user_id),
  device_id uuid REFERENCES user_device(id),
  device_name text NOT NULL,
  channel text NOT NULL DEFAULT 'app' CHECK (channel IN ('app', 'web', 'ussd')),
  external_session_id text,
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  revoked_reason text
);
CREATE INDEX user_session_user_active_idx ON user_session (user_id, expires_at) WHERE revoked_at IS NULL;

CREATE TABLE refresh_token (
  token_hash text PRIMARY KEY,
  family_id uuid NOT NULL,
  session_id uuid NOT NULL REFERENCES user_session(session_id),
  user_id uuid NOT NULL REFERENCES user_account(user_id),
  external_refresh_token_enc bytea,
  parent_hash text,
  expires_at timestamptz NOT NULL,
  rotated_at timestamptz,
  revoked_at timestamptz,
  in_flight_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX refresh_token_family_idx ON refresh_token (family_id);
CREATE INDEX refresh_token_session_idx ON refresh_token (session_id);

CREATE TABLE revoked_token (
  id text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES user_account(user_id),
  kind text NOT NULL CHECK (kind IN ('session', 'user_not_before')),
  not_before timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX revoked_token_user_idx ON revoked_token (user_id, not_before);

CREATE TABLE recovery_request (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES user_account(user_id),
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ready', 'completed', 'cancelled')),
  ready_at timestamptz NOT NULL,
  completed_at timestamptz,
  reason text,
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid
);
CREATE INDEX recovery_request_user_idx ON recovery_request (user_id, status);

CREATE TABLE staff_role_assignment (
  user_id uuid NOT NULL REFERENCES user_account(user_id),
  role text NOT NULL,
  assigned_by uuid,
  assigned_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, role)
);

ALTER TABLE outbox_event
  ADD COLUMN IF NOT EXISTS tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
  ADD COLUMN IF NOT EXISTS version int NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS correlation_id uuid,
  ADD COLUMN IF NOT EXISTS request_id text,
  ADD COLUMN IF NOT EXISTS attempts int NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS last_error text;
