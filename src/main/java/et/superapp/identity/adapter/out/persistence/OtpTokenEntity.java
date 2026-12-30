package et.superapp.identity.adapter.out.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "otp_token")
public class OtpTokenEntity {
    @Id
    @Column(name = "token_hash")
    private String tokenHash;

    @Column(name = "challenge_id", nullable = false)
    private UUID challengeId;

    @Column(name = "phone_hash", nullable = false)
    private String phoneHash;

    @Column(name = "phone_enc")
    private byte[] phoneEnc;

    @Column(name = "purpose", nullable = false)
    private String purpose;

    @Column(name = "device_key")
    private String deviceKey;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "used_at")
    private Instant usedAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected OtpTokenEntity() {}

    public OtpTokenEntity(
            String tokenHash, UUID challengeId, String phoneHash, byte[] phoneEnc, String purpose,
            String deviceKey, Instant expiresAt, Instant now) {
        this.tokenHash = tokenHash;
        this.challengeId = challengeId;
        this.phoneHash = phoneHash;
        this.phoneEnc = phoneEnc;
        this.purpose = purpose;
        this.deviceKey = deviceKey;
        this.expiresAt = expiresAt;
        this.createdAt = now;
        this.updatedAt = now;
    }

    public String getTokenHash() { return tokenHash; }
    public UUID getChallengeId() { return challengeId; }
    public String getPhoneHash() { return phoneHash; }
    public byte[] getPhoneEnc() { return phoneEnc; }
    public String getPurpose() { return purpose; }
    public String getDeviceKey() { return deviceKey; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getUsedAt() { return usedAt; }
    public void setUsedAt(Instant usedAt) { this.usedAt = usedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
