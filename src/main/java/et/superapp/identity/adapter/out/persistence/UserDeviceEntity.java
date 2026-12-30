package et.superapp.identity.adapter.out.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "user_device")
public class UserDeviceEntity {
    @Id
    @Column(name = "id")
    private UUID id;

    @Column(name = "user_id", nullable = false)
    private UUID userId;

    @Column(name = "device_key", nullable = false)
    private String deviceKey;

    @Column(name = "name")
    private String name;

    @Column(name = "trusted_at")
    private Instant trustedAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected UserDeviceEntity() {}

    public UserDeviceEntity(
            UUID id, UUID userId, String deviceKey, String name,
            Instant trustedAt, Instant revokedAt, Instant now) {
        this.id = id;
        this.userId = userId;
        this.deviceKey = deviceKey;
        this.name = name;
        this.trustedAt = trustedAt;
        this.revokedAt = revokedAt;
        this.createdAt = now;
        this.updatedAt = now;
    }

    public UUID getId() { return id; }
    public UUID getUserId() { return userId; }
    public String getDeviceKey() { return deviceKey; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public Instant getTrustedAt() { return trustedAt; }
    public void setTrustedAt(Instant trustedAt) { this.trustedAt = trustedAt; }
    public Instant getRevokedAt() { return revokedAt; }
    public void setRevokedAt(Instant revokedAt) { this.revokedAt = revokedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
