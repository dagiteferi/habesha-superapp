package et.superapp.identity.adapter.out.persistence;

import et.superapp.identity.application.port.out.SessionStorePort;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class SessionStoreAdapter implements SessionStorePort {

    private final JdbcTemplate jdbc;

    public SessionStoreAdapter(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void saveSession(UserSessionRecord s) {
        jdbc.update("""
                INSERT INTO user_session
                  (session_id, user_id, device_id, device_name, channel, external_session_id,
                   created_at, updated_at, expires_at, revoked_at, revoked_reason)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                s.sessionId(), s.userId(), s.deviceId(), s.deviceName(), s.channel(),
                s.externalSessionId(), Timestamp.from(s.createdAt()), Timestamp.from(s.createdAt()),
                Timestamp.from(s.expiresAt()),
                s.revokedAt() == null ? null : Timestamp.from(s.revokedAt()),
                s.revokedReason());
    }

    @Override
    public Optional<UserSessionRecord> findSessionById(UUID sessionId) {
        List<UserSessionRecord> list = jdbc.query("""
                SELECT session_id, user_id, device_id, device_name, channel, external_session_id,
                       created_at, expires_at, revoked_at, revoked_reason
                FROM user_session WHERE session_id = ?
                """, (rs, i) -> mapSession(rs), sessionId);
        return list.stream().findFirst();
    }

    @Override
    public List<UserSessionRecord> findActiveSessionsByUser(UUID userId, Instant now) {
        return jdbc.query("""
                SELECT session_id, user_id, device_id, device_name, channel, external_session_id,
                       created_at, expires_at, revoked_at, revoked_reason
                FROM user_session
                WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
                ORDER BY created_at DESC
                """, (rs, i) -> mapSession(rs), userId, Timestamp.from(now));
    }

    @Override
    public List<UUID> revokeSession(UUID sessionId, Instant revokedAt, String reason) {
        int updated = jdbc.update("""
                UPDATE user_session SET revoked_at = ?, revoked_reason = ?, updated_at = ?
                WHERE session_id = ? AND revoked_at IS NULL
                """, Timestamp.from(revokedAt), reason, Timestamp.from(revokedAt), sessionId);
        revokeRefreshTokensForSession(sessionId, revokedAt);
        return updated > 0 ? List.of(sessionId) : List.of();
    }

    @Override
    public List<UUID> revokeSessionsForDevice(UUID userId, UUID deviceId, Instant revokedAt, String reason) {
        List<UUID> ids = jdbc.queryForList("""
                SELECT session_id FROM user_session
                WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL
                """, UUID.class, userId, deviceId);
        if (!ids.isEmpty()) {
            jdbc.update("""
                    UPDATE user_session SET revoked_at = ?, revoked_reason = ?, updated_at = ?
                    WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL
                    """, Timestamp.from(revokedAt), reason, Timestamp.from(revokedAt), userId, deviceId);
            for (UUID id : ids) {
                revokeRefreshTokensForSession(id, revokedAt);
                recordSessionRevocation(id, userId, revokedAt, revokedAt.plusSeconds(86400 * 7L));
            }
        }
        return ids;
    }

    @Override
    public List<UUID> revokeAllSessionsForUser(UUID userId, Instant revokedAt, String reason) {
        List<UUID> ids = jdbc.queryForList("""
                SELECT session_id FROM user_session
                WHERE user_id = ? AND revoked_at IS NULL
                """, UUID.class, userId);
        jdbc.update("""
                UPDATE user_session SET revoked_at = ?, revoked_reason = ?, updated_at = ?
                WHERE user_id = ? AND revoked_at IS NULL
                """, Timestamp.from(revokedAt), reason, Timestamp.from(revokedAt), userId);
        jdbc.update("""
                UPDATE refresh_token SET revoked_at = ?
                WHERE user_id = ? AND revoked_at IS NULL
                """, Timestamp.from(revokedAt), userId);
        recordUserNotBefore(userId, revokedAt, revokedAt.plusSeconds(86400 * 7L));
        return ids;
    }

    @Override
    public void saveRefreshToken(RefreshTokenRecord t) {
        jdbc.update("""
                INSERT INTO refresh_token
                  (token_hash, family_id, session_id, user_id, external_refresh_token_enc,
                   parent_hash, expires_at, rotated_at, revoked_at, in_flight_until, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                t.tokenHash(), t.familyId(), t.sessionId(), t.userId(), t.externalRefreshTokenEnc(),
                t.parentHash(), Timestamp.from(t.expiresAt()),
                t.rotatedAt() == null ? null : Timestamp.from(t.rotatedAt()),
                t.revokedAt() == null ? null : Timestamp.from(t.revokedAt()),
                t.inFlightUntil() == null ? null : Timestamp.from(t.inFlightUntil()),
                Timestamp.from(Instant.now()));
    }

    @Override
    public Optional<RefreshTokenRecord> findRefreshTokenForUpdate(String tokenHash) {
        List<RefreshTokenRecord> list = jdbc.query("""
                SELECT token_hash, family_id, session_id, user_id, external_refresh_token_enc,
                       parent_hash, expires_at, rotated_at, revoked_at, in_flight_until
                FROM refresh_token WHERE token_hash = ? FOR UPDATE
                """, (rs, i) -> new RefreshTokenRecord(
                rs.getString("token_hash"),
                rs.getObject("family_id", UUID.class),
                rs.getObject("session_id", UUID.class),
                rs.getObject("user_id", UUID.class),
                rs.getBytes("external_refresh_token_enc"),
                rs.getString("parent_hash"),
                rs.getTimestamp("expires_at").toInstant(),
                rs.getTimestamp("rotated_at") == null ? null : rs.getTimestamp("rotated_at").toInstant(),
                rs.getTimestamp("revoked_at") == null ? null : rs.getTimestamp("revoked_at").toInstant(),
                rs.getTimestamp("in_flight_until") == null ? null : rs.getTimestamp("in_flight_until").toInstant()
        ), tokenHash);
        return list.stream().findFirst();
    }

    @Override
    public void markRefreshInFlight(String tokenHash, Instant inFlightUntil) {
        jdbc.update("UPDATE refresh_token SET in_flight_until = ? WHERE token_hash = ?",
                inFlightUntil == null ? null : Timestamp.from(inFlightUntil), tokenHash);
    }

    @Override
    public void markRefreshRotated(String tokenHash, Instant rotatedAt) {
        jdbc.update("UPDATE refresh_token SET rotated_at = ?, in_flight_until = NULL WHERE token_hash = ?",
                Timestamp.from(rotatedAt), tokenHash);
    }

    @Override
    public void revokeRefreshFamily(UUID familyId, Instant revokedAt) {
        jdbc.update("UPDATE refresh_token SET revoked_at = ?, in_flight_until = NULL WHERE family_id = ? AND revoked_at IS NULL",
                Timestamp.from(revokedAt), familyId);
    }

    @Override
    public void revokeRefreshTokensForSession(UUID sessionId, Instant revokedAt) {
        jdbc.update("UPDATE refresh_token SET revoked_at = ?, in_flight_until = NULL WHERE session_id = ? AND revoked_at IS NULL",
                Timestamp.from(revokedAt), sessionId);
    }

    @Override
    public void recordSessionRevocation(UUID sessionId, UUID userId, Instant notBefore, Instant expiresAt) {
        jdbc.update("""
                INSERT INTO revoked_token (id, user_id, kind, not_before, expires_at, created_at)
                VALUES (?, ?, 'session', ?, ?, ?)
                ON CONFLICT (id) DO UPDATE SET not_before = EXCLUDED.not_before, expires_at = EXCLUDED.expires_at
                """, "sid:" + sessionId, userId, Timestamp.from(notBefore), Timestamp.from(expiresAt), Timestamp.from(notBefore));
    }

    @Override
    public void recordUserNotBefore(UUID userId, Instant notBefore, Instant expiresAt) {
        jdbc.update("""
                INSERT INTO revoked_token (id, user_id, kind, not_before, expires_at, created_at)
                VALUES (?, ?, 'user_not_before', ?, ?, ?)
                ON CONFLICT (id) DO UPDATE SET not_before = EXCLUDED.not_before, expires_at = EXCLUDED.expires_at
                """, "usr:" + userId, userId, Timestamp.from(notBefore), Timestamp.from(expiresAt), Timestamp.from(notBefore));
    }

    @Override
    public boolean isTokenRevoked(UUID userId, UUID sessionId, Instant issuedAt) {
        if (sessionId != null) {
            Integer sessionCount = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM revoked_token WHERE id = ?",
                    Integer.class, "sid:" + sessionId);
            if (sessionCount != null && sessionCount > 0) {
                return true;
            }
        }
        if (userId != null) {
            List<Timestamp> nbfList = jdbc.queryForList(
                    "SELECT not_before FROM revoked_token WHERE id = ?",
                    Timestamp.class, "usr:" + userId);
            if (!nbfList.isEmpty()) {
                Instant notBefore = nbfList.getFirst().toInstant();
                if (issuedAt == null || !issuedAt.isAfter(notBefore)) {
                    return true;
                }
            }
        }
        return false;
    }

    private UserSessionRecord mapSession(java.sql.ResultSet rs) throws java.sql.SQLException {
        return new UserSessionRecord(
                rs.getObject("session_id", UUID.class),
                rs.getObject("user_id", UUID.class),
                rs.getObject("device_id", UUID.class),
                rs.getString("device_name"),
                rs.getString("channel"),
                rs.getString("external_session_id"),
                rs.getTimestamp("created_at").toInstant(),
                rs.getTimestamp("expires_at").toInstant(),
                rs.getTimestamp("revoked_at") == null ? null : rs.getTimestamp("revoked_at").toInstant(),
                rs.getString("revoked_reason"));
    }
}
