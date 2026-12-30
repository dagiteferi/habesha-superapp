package et.superapp.identity.application.port.out;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SessionStorePort {
    void saveSession(UserSessionRecord session);
    Optional<UserSessionRecord> findSessionById(UUID sessionId);
    List<UserSessionRecord> findActiveSessionsByUser(UUID userId, Instant now);
    List<UUID> revokeSession(UUID sessionId, Instant revokedAt, String reason);
    List<UUID> revokeSessionsForDevice(UUID userId, UUID deviceId, Instant revokedAt, String reason);
    List<UUID> revokeAllSessionsForUser(UUID userId, Instant revokedAt, String reason);

    void saveRefreshToken(RefreshTokenRecord token);
    Optional<RefreshTokenRecord> findRefreshTokenForUpdate(String tokenHash);
    void markRefreshInFlight(String tokenHash, Instant inFlightUntil);
    void markRefreshRotated(String tokenHash, Instant rotatedAt);
    void revokeRefreshFamily(UUID familyId, Instant revokedAt);
    void revokeRefreshTokensForSession(UUID sessionId, Instant revokedAt);

    void recordSessionRevocation(UUID sessionId, UUID userId, Instant notBefore, Instant expiresAt);
    void recordUserNotBefore(UUID userId, Instant notBefore, Instant expiresAt);
    boolean isTokenRevoked(UUID userId, UUID sessionId, Instant issuedAt);

    record UserSessionRecord(
            UUID sessionId,
            UUID userId,
            UUID deviceId,
            String deviceName,
            String channel,
            String externalSessionId,
            Instant createdAt,
            Instant expiresAt,
            Instant revokedAt,
            String revokedReason) {}

    record RefreshTokenRecord(
            String tokenHash,
            UUID familyId,
            UUID sessionId,
            UUID userId,
            byte[] externalRefreshTokenEnc,
            String parentHash,
            Instant expiresAt,
            Instant rotatedAt,
            Instant revokedAt,
            Instant inFlightUntil) {}
}
