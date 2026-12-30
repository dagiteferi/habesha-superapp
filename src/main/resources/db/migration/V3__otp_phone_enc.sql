-- Store encrypted phone reference on OTP challenge and token so registration can copy
-- phone_enc to user_account without ever persisting plaintext phone numbers.
ALTER TABLE otp_challenge ADD COLUMN IF NOT EXISTS phone_enc bytea;
ALTER TABLE otp_token ADD COLUMN IF NOT EXISTS phone_enc bytea;
