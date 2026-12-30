package et.superapp.identity.application.usecase;

import et.superapp.identity.application.port.out.AuditLogPort;
import et.superapp.identity.application.port.out.CryptoPort;
import et.superapp.identity.application.port.out.IdentityProviderPort;
import et.superapp.identity.application.port.out.OutboxPort;
import et.superapp.identity.application.port.out.RateLimiterPort;
import et.superapp.identity.application.port.out.SessionStorePort;
import et.superapp.identity.application.port.out.TokenIssuerPort;
import et.superapp.identity.application.port.out.UserStorePort;
import et.superapp.identity.domain.event.SessionRevokedEvent;
import et.superapp.identity.domain.event.UserLockedEvent;
import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import et.superapp.identity.domain.model.UserAccount;
import et.superapp.identity.domain.model.UserDevice;
import et.superapp.identity.domain.model.vo.DeviceKey;
import et.superapp.identity.domain.model.vo.PhoneNumber;
import et.superapp.identity.domain.model.vo.Pin;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

    private final UserStorePort userStore;
    private final SessionStorePort sessionStore;
    private final IdentityProviderPort idp;
    private final TokenIssuerPort tokenIssuer;
    private final CryptoPort crypto;
    private final OutboxPort outbox;
    private final AuditLogPort audit;
    private final RateLimiterPort rateLimiter;
    private final UUID tenantId;
    private final boolean keycloakEnabled;
    private final int lockThreshold;
    private final Duration lockDuration;
    private final int accessTtlSeconds;
    private final int refreshTtlSeconds;
    private final int loginPerMinute;

    public AuthService(
            UserStorePort userStore,
            SessionStorePort sessionStore,
            IdentityProviderPort idp,
            TokenIssuerPort tokenIssuer,
            CryptoPort crypto,
            OutboxPort outbox,
            AuditLogPort audit,
            RateLimiterPort rateLimiter,
            @Value("${identity.tenant-id:00000000-0000-0000-0000-000000000001}") UUID tenantId,
            @Value("${identity.keycloak.enabled:true}") boolean keycloakEnabled,
            @Value("${identity.lock-threshold:5}") int lockThreshold,
            @Value("${identity.lock-duration-minutes:15}") int lockDurationMinutes,
            @Value("${identity.access-ttl-seconds:900}") int accessTtlSeconds,
            @Value("${identity.refresh-ttl-seconds:604800}") int refreshTtlSeconds,
            @Value("${identity.rate-limit.login-per-minute:5}") int loginPerMinute) {
        this.userStore = userStore;
        this.sessionStore = sessionStore;
        this.idp = idp;
        this.tokenIssuer = tokenIssuer;
        this.crypto = crypto;
        this.outbox = outbox;
        this.audit = audit;
        this.rateLimiter = rateLimiter;
        this.tenantId = tenantId;
        this.keycloakEnabled = keycloakEnabled;
        this.lockThreshold = lockThreshold;
        this.lockDuration = Duration.ofMinutes(lockDurationMinutes);
        this.accessTtlSeconds = accessTtlSeconds;
        this.refreshTtlSeconds = refreshTtlSeconds;
        this.loginPerMinute = loginPerMinute;
    }

    @Transactional(noRollbackFor = IdentityException.class)
    public TokenPairResponse login(PhoneNumber phone, Pin pin, DeviceKey deviceKey, String requestId) {
        Instant now = Instant.now();
        String phoneHash = crypto.keyedHash(phone.value());
        String bucket = "login:" + phoneHash + ":" + crypto.sha256Hex(deviceKey.value());
        if (!rateLimiter.tryAcquire(bucket, loginPerMinute, 60)) {
            throw new IdentityException(ErrorCode.RATE_LIMITED);
        }
        Optional<UserAccount> maybeUser = userStore.findUserByPhoneHashForUpdate(phoneHash);

        // Same answer for unknown user and wrong PIN to prevent user enumeration.
        if (maybeUser.isEmpty()) {
            crypto.hashSecret(pin.value()); // equalize timing
            audit.record("anonymous", "LOGIN", "unknown", requestId, "FAILED");
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }

        UserAccount user = maybeUser.get();
        if (user.isDisabled()) {
            audit.record(user.userId().toString(), "LOGIN", user.userId().toString(), requestId, "DISABLED");
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        if (user.isLockedAt(now)) {
            audit.record(user.userId().toString(), "LOGIN", user.userId().toString(), requestId, "LOCKED");
            throw new IdentityException(ErrorCode.ACCOUNT_LOCKED);
        }
        user.clearExpiredLock(now);

        IdentityProviderPort.TokenPair idpTokens;
        try {
            idpTokens = idp.authenticateCustomer(user.userId(), pin.value());
        } catch (IdentityException ex) {
            if (ex.code() == ErrorCode.DEPENDENCY_UNAVAILABLE) {
                throw ex;
            }
            boolean justLocked = user.recordFailure(now, lockThreshold, lockDuration);
            userStore.saveUser(user);
            if (justLocked) {
                outbox.append(new UserLockedEvent(user.userId(), user.lockedUntil()), tenantId, user.userId(), requestId);
                audit.record(user.userId().toString(), "LOGIN", user.userId().toString(), requestId, "LOCKED");
                throw new IdentityException(ErrorCode.ACCOUNT_LOCKED);
            }
            audit.record(user.userId().toString(), "LOGIN", user.userId().toString(), requestId, "FAILED");
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }

        user.recordSuccess();
        userStore.saveUser(user);

        Optional<UserDevice> deviceOpt = userStore.findDeviceByUserAndKey(user.userId(), deviceKey.value());
        if (deviceOpt.isEmpty() || !deviceOpt.get().isTrusted()) {
            audit.record(user.userId().toString(), "LOGIN", user.userId().toString(), requestId, "DEVICE_NOT_TRUSTED");
            throw new IdentityException(ErrorCode.DEVICE_NOT_TRUSTED);
        }
        UserDevice device = deviceOpt.get();

        UUID sessionId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        sessionStore.saveSession(new SessionStorePort.UserSessionRecord(
                sessionId, user.userId(), device.id(), device.name(), "app",
                idpTokens.externalSessionId(), now, now.plusSeconds(refreshTtlSeconds), null, null));

        String refreshToken = crypto.randomOpaqueToken();
        sessionStore.saveRefreshToken(new SessionStorePort.RefreshTokenRecord(
                crypto.sha256Hex(refreshToken), familyId, sessionId, user.userId(),
                idpTokens.refreshToken() == null ? null : crypto.encrypt(idpTokens.refreshToken()),
                null, now.plusSeconds(refreshTtlSeconds), null, null, null));

        String accessToken = keycloakEnabled
                ? idpTokens.accessToken()
                : tokenIssuer.issueAccessToken(
                        user.userId(), user.partyRef(), user.kind(),
                        List.of(user.kind().name()),
                        List.of("PROFILE:READ", "DEVICE:MANAGE", "SESSION:MANAGE"),
                        sessionId, accessTtlSeconds);
        int expiresIn = keycloakEnabled ? idpTokens.expiresIn() : accessTtlSeconds;

        audit.record(user.userId().toString(), "LOGIN", user.userId().toString(), requestId, "SUCCESS");
        return new TokenPairResponse(accessToken, refreshToken, expiresIn);
    }

    @Transactional(noRollbackFor = IdentityException.class)
    public TokenPairResponse refresh(String rawRefreshToken, String requestId) {
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        Instant now = Instant.now();
        String tokenHash = crypto.sha256Hex(rawRefreshToken);
        SessionStorePort.RefreshTokenRecord stored = sessionStore.findRefreshTokenForUpdate(tokenHash)
                .orElseThrow(() -> new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED));

        if (stored.revokedAt() != null || !now.isBefore(stored.expiresAt())) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }

        // Reuse detection: if an already-rotated token is presented again, revoke the entire family & session.
        if (stored.rotatedAt() != null) {
            sessionStore.revokeRefreshFamily(stored.familyId(), now);
            List<UUID> revoked = sessionStore.revokeSession(stored.sessionId(), now, "refresh_reuse");
            sessionStore.recordSessionRevocation(stored.sessionId(), stored.userId(), now, now.plusSeconds(refreshTtlSeconds));
            if (!revoked.isEmpty()) {
                outbox.append(
                        new SessionRevokedEvent(stored.userId(), revoked, now),
                        tenantId, stored.sessionId(), requestId);
            }
            audit.record(stored.userId().toString(), "REFRESH_REUSE", stored.sessionId().toString(), requestId, "REVOKED");
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }

        // Concurrent refresh in-flight guard.
        if (stored.inFlightUntil() != null && now.isBefore(stored.inFlightUntil())) {
            throw new IdentityException(ErrorCode.REFRESH_IN_FLIGHT);
        }

        UserAccount user = userStore.findUserById(stored.userId())
                .orElseThrow(() -> new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED));
        if (user.isDisabled()) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }

        sessionStore.markRefreshInFlight(tokenHash, now.plusSeconds(5));
        String externalRefresh = stored.externalRefreshTokenEnc() == null
                ? null : crypto.decrypt(stored.externalRefreshTokenEnc());
        IdentityProviderPort.TokenPair idpTokens = idp.refreshCustomer(externalRefresh);

        sessionStore.markRefreshRotated(tokenHash, now);
        String newRefresh = crypto.randomOpaqueToken();
        sessionStore.saveRefreshToken(new SessionStorePort.RefreshTokenRecord(
                crypto.sha256Hex(newRefresh), stored.familyId(), stored.sessionId(), stored.userId(),
                idpTokens.refreshToken() == null ? null : crypto.encrypt(idpTokens.refreshToken()),
                tokenHash, now.plusSeconds(refreshTtlSeconds), null, null, null));

        String accessToken = keycloakEnabled
                ? idpTokens.accessToken()
                : tokenIssuer.issueAccessToken(
                        user.userId(), user.partyRef(), user.kind(),
                        List.of(user.kind().name()),
                        List.of("PROFILE:READ", "DEVICE:MANAGE", "SESSION:MANAGE"),
                        stored.sessionId(), accessTtlSeconds);
        int expiresIn = keycloakEnabled ? idpTokens.expiresIn() : accessTtlSeconds;

        audit.record(user.userId().toString(), "REFRESH", stored.sessionId().toString(), requestId, "SUCCESS");
        return new TokenPairResponse(accessToken, newRefresh, expiresIn);
    }

    @Transactional
    public void logout(UUID userId, UUID sessionId, String requestId) {
        if (sessionId == null) {
            return;
        }
        Instant now = Instant.now();
        UserAccount user = userStore.findUserById(userId).orElse(null);
        sessionStore.findSessionById(sessionId).ifPresent(session -> {
            if (!session.userId().equals(userId)) {
                return;
            }
            if (session.externalSessionId() != null && user != null) {
                idp.revokeSession(user.keycloakRealm(), session.externalSessionId());
            }
        });
        List<UUID> revoked = sessionStore.revokeSession(sessionId, now, "logout");
        sessionStore.recordSessionRevocation(sessionId, userId, now, now.plusSeconds(refreshTtlSeconds));
        if (!revoked.isEmpty()) {
            outbox.append(new SessionRevokedEvent(userId, revoked, now), tenantId, sessionId, requestId);
        }
        audit.record(userId.toString(), "LOGOUT", sessionId.toString(), requestId, "SUCCESS");
    }

    public record TokenPairResponse(String accessToken, String refreshToken, int expiresIn) {}
}
