package et.superapp.identity.adapter.out.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "otp_challenge")
public class OtpChallengeEntity {
    @Id
    @Column(name = "id")
    private UUID id;

    @Column(name = "phone_hash", nullable = false)
    private String phoneHash;

    @Column(name = "phone_enc")
    private byte[] phoneEnc;

    @Column(name = "purpose", nullable = false)
    private String purpose;

    @Column(name = "device_key")
    private String deviceKey;

    @Column(name = "code_hash", nullable = false)
    private String codeHash;

    @Column(name = "attempts", nullable = false)
    private int attempts;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "used_at")
    private Instant usedAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected OtpChallengeEntity() {}

    public OtpChallengeEntity(
            UUID id, String phoneHash, byte[] phoneEnc, String purpose, String deviceKey, String codeHash,
            int attempts, Instant expiresAt, Instant usedAt, Instant now) {
        this.id = id;
        this.phoneHash = phoneHash;
        this.phoneEnc = phoneEnc;
        this.purpose = purpose;
        this.deviceKey = deviceKey;
        this.codeHash = codeHash;
        this.attempts = attempts;
        this.expiresAt = expiresAt;
        this.usedAt = usedAt;
        this.createdAt = now;
        this.updatedAt = now;
    }

    public UUID getId() { return id; }
    public String getPhoneHash() { return phoneHash; }
    public byte[] getPhoneEnc() { return phoneEnc; }
    public String getPurpose() { return purpose; }
    public String getDeviceKey() { return deviceKey; }
    public String getCodeHash() { return codeHash; }
    public int getAttempts() { return attempts; }
    public void setAttempts(int attempts) { this.attempts = attempts; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getUsedAt() { return usedAt; }
    public void setUsedAt(Instant usedAt) { this.usedAt = usedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
