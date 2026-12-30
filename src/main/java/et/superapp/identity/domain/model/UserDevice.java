package et.superapp.identity.domain.model;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public final class UserDevice {
    private final UUID id;
    private final UUID userId;
    private final String deviceKey;
    private String name;
    private Instant trustedAt;
    private Instant revokedAt;

    public UserDevice(UUID id, UUID userId, String deviceKey, String name, Instant trustedAt, Instant revokedAt) {
        this.id = Objects.requireNonNull(id, "id");
        this.userId = Objects.requireNonNull(userId, "userId");
        this.deviceKey = Objects.requireNonNull(deviceKey, "deviceKey");
        this.name = name == null || name.isBlank() ? deviceKey : name;
        this.trustedAt = trustedAt;
        this.revokedAt = revokedAt;
    }

    public static UserDevice trustNew(UUID id, UUID userId, String deviceKey, String name, Instant now) {
        return new UserDevice(id, userId, deviceKey, name, now, null);
    }

    public boolean isTrusted() {
        return trustedAt != null && revokedAt == null;
    }

    public void trust(Instant now) {
        this.trustedAt = Objects.requireNonNull(now, "now");
        this.revokedAt = null;
    }

    public void revoke(Instant now) {
        this.revokedAt = Objects.requireNonNull(now, "now");
    }

    public UUID id() { return id; }
    public UUID userId() { return userId; }
    public String deviceKey() { return deviceKey; }
    public String name() { return name; }
    public Instant trustedAt() { return trustedAt; }
    public Instant revokedAt() { return revokedAt; }
}
