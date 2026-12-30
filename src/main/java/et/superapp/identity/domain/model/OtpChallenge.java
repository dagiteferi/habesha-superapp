package et.superapp.identity.domain.model;

import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public final class OtpChallenge {
    private final UUID id;
    private final String phoneHash;
    private final byte[] phoneEnc;
    private final OtpPurpose purpose;
    private final String deviceKey;
    private final String codeHash;
    private int attempts;
    private final Instant expiresAt;
    private Instant usedAt;

    public OtpChallenge(
            UUID id,
            String phoneHash,
            byte[] phoneEnc,
            OtpPurpose purpose,
            String deviceKey,
            String codeHash,
            int attempts,
            Instant expiresAt,
            Instant usedAt) {
        this.id = Objects.requireNonNull(id, "id");
        this.phoneHash = Objects.requireNonNull(phoneHash, "phoneHash");
        this.phoneEnc = phoneEnc == null ? null : phoneEnc.clone();
        this.purpose = Objects.requireNonNull(purpose, "purpose");
        this.deviceKey = deviceKey;
        this.codeHash = Objects.requireNonNull(codeHash, "codeHash");
        this.attempts = Math.max(0, attempts);
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt");
        this.usedAt = usedAt;
    }

    public OtpChallenge(
            UUID id,
            String phoneHash,
            OtpPurpose purpose,
            String deviceKey,
            String codeHash,
            int attempts,
            Instant expiresAt,
            Instant usedAt) {
        this(id, phoneHash, null, purpose, deviceKey, codeHash, attempts, expiresAt, usedAt);
    }

    public static OtpChallenge create(
            UUID id,
            String phoneHash,
            byte[] phoneEnc,
            OtpPurpose purpose,
            String deviceKey,
            String codeHash,
            Instant expiresAt) {
        return new OtpChallenge(id, phoneHash, phoneEnc, purpose, deviceKey, codeHash, 0, expiresAt, null);
    }

    public static OtpChallenge create(
            UUID id,
            String phoneHash,
            OtpPurpose purpose,
            String deviceKey,
            String codeHash,
            Instant expiresAt) {
        return new OtpChallenge(id, phoneHash, null, purpose, deviceKey, codeHash, 0, expiresAt, null);
    }

    public void assertUsable(Instant now, int maxAttempts) {
        if (usedAt != null) {
            throw new IdentityException(ErrorCode.CODE_INVALID, "Code has already been used");
        }
        if (!now.isBefore(expiresAt)) {
            throw new IdentityException(ErrorCode.CODE_EXPIRED, "Code is too old");
        }
        if (attempts >= maxAttempts) {
            throw new IdentityException(ErrorCode.CODE_INVALID, "Too many failed code attempts");
        }
    }

    public void recordFailedAttempt(int maxAttempts) {
        this.attempts++;
        if (this.attempts >= maxAttempts) {
            this.usedAt = Instant.now();
        }
    }

    public void markUsed(Instant now) {
        this.usedAt = Objects.requireNonNull(now, "now");
    }

    public UUID id() { return id; }
    public String phoneHash() { return phoneHash; }
    public byte[] phoneEnc() { return phoneEnc == null ? null : phoneEnc.clone(); }
    public OtpPurpose purpose() { return purpose; }
    public String deviceKey() { return deviceKey; }
    public String codeHash() { return codeHash; }
    public int attempts() { return attempts; }
    public Instant expiresAt() { return expiresAt; }
    public Instant usedAt() { return usedAt; }
}
