package et.superapp.identity.application.usecase;

import et.superapp.identity.application.port.out.AuditLogPort;
import et.superapp.identity.application.port.out.IdentityProviderPort;
import et.superapp.identity.application.port.out.OutboxPort;
import et.superapp.identity.application.port.out.SessionStorePort;
import et.superapp.identity.application.port.out.TokenIssuerPort;
import et.superapp.identity.application.port.out.UserStorePort;
import et.superapp.identity.domain.event.DeviceChangedEvent;
import et.superapp.identity.domain.event.SessionRevokedEvent;
import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import et.superapp.identity.domain.model.UserAccount;
import et.superapp.identity.domain.model.UserDevice;
import et.superapp.identity.domain.model.vo.Pin;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class DeviceSessionService {

    private final UserStorePort userStore;
    private final SessionStorePort sessionStore;
    private final IdentityProviderPort idp;
    private final TokenIssuerPort tokenIssuer;
    private final OutboxPort outbox;
    private final AuditLogPort audit;
    private final UUID tenantId;
    private final int stepUpTtlSeconds;
    private final int refreshTtlSeconds;

    public DeviceSessionService(
            UserStorePort userStore,
            SessionStorePort sessionStore,
            IdentityProviderPort idp,
            TokenIssuerPort tokenIssuer,
            OutboxPort outbox,
            AuditLogPort audit,
            @Value("${identity.tenant-id:00000000-0000-0000-0000-000000000001}") UUID tenantId,
            @Value("${identity.step-up-ttl-seconds:120}") int stepUpTtlSeconds,
            @Value("${identity.refresh-ttl-seconds:604800}") int refreshTtlSeconds) {
        this.userStore = userStore;
        this.sessionStore = sessionStore;
        this.idp = idp;
        this.tokenIssuer = tokenIssuer;
        this.outbox = outbox;
        this.audit = audit;
        this.tenantId = tenantId;
        this.stepUpTtlSeconds = stepUpTtlSeconds;
        this.refreshTtlSeconds = refreshTtlSeconds;
    }

    public MeView getMe(UUID userId) {
        UserAccount user = userStore.findUserById(userId)
                .orElseThrow(() -> new IdentityException(ErrorCode.NOT_FOUND));
        return new MeView(user.userId(), user.partyRef(), user.kind().name(), user.language().name());
    }

    public List<DeviceView> listDevices(UUID userId) {
        return userStore.findActiveDevicesByUser(userId).stream()
                .map(d -> new DeviceView(d.id(), d.name(), d.trustedAt()))
                .toList();
    }

    @Transactional
    public void removeDevice(UUID userId, UUID deviceId, String requestId) {
        UserDevice device = userStore.findDeviceById(deviceId)
                .filter(d -> d.userId().equals(userId) && d.isTrusted())
                .orElseThrow(() -> new IdentityException(ErrorCode.NOT_FOUND));

        Instant now = Instant.now();
        device.revoke(now);
        userStore.saveDevice(device);

        UserAccount user = userStore.findUserById(userId).orElse(null);
        List<UUID> revoked = sessionStore.revokeSessionsForDevice(userId, deviceId, now, "device_removed");
        if (user != null) {
            for (UUID sid : revoked) {
                sessionStore.findSessionById(sid).ifPresent(s -> {
                    if (s.externalSessionId() != null) {
                        idp.revokeSession(user.keycloakRealm(), s.externalSessionId());
                    }
                });
            }
        }

        outbox.append(
                new DeviceChangedEvent(userId, user == null ? null : user.partyRef(), deviceId),
                tenantId, deviceId, requestId);
        if (!revoked.isEmpty()) {
            outbox.append(new SessionRevokedEvent(userId, revoked, now), tenantId, deviceId, requestId);
        }
        audit.record(userId.toString(), "DEVICE_REMOVE", deviceId.toString(), requestId, "SUCCESS");
    }

    public List<SessionView> listSessions(UUID userId, UUID currentSessionId) {
        Instant now = Instant.now();
        return sessionStore.findActiveSessionsByUser(userId, now).stream()
                .map(s -> new SessionView(
                        s.sessionId(),
                        s.deviceName(),
                        s.createdAt(),
                        s.sessionId().equals(currentSessionId)))
                .toList();
    }

    @Transactional
    public void revokeSession(UUID userId, UUID sessionId, String requestId) {
        SessionStorePort.UserSessionRecord session = sessionStore.findSessionById(sessionId)
                .filter(s -> s.userId().equals(userId) && s.revokedAt() == null)
                .orElseThrow(() -> new IdentityException(ErrorCode.NOT_FOUND));

        Instant now = Instant.now();
        UserAccount user = userStore.findUserById(userId).orElse(null);
        if (user != null && session.externalSessionId() != null) {
            idp.revokeSession(user.keycloakRealm(), session.externalSessionId());
        }
        List<UUID> revoked = sessionStore.revokeSession(sessionId, now, "user_revoked");
        sessionStore.recordSessionRevocation(sessionId, userId, now, now.plusSeconds(refreshTtlSeconds));
        if (!revoked.isEmpty()) {
            outbox.append(new SessionRevokedEvent(userId, revoked, now), tenantId, sessionId, requestId);
        }
        audit.record(userId.toString(), "SESSION_REVOKE", sessionId.toString(), requestId, "SUCCESS");
    }

    public StepUpResult issueStepUp(
            UUID userId, UUID sessionId, String rawPin, String rawCode,
            long amountSantim, String reference, String requestId) {
        if (amountSantim < 0 || reference == null || reference.isBlank() || reference.length() > 100) {
            throw new IdentityException(ErrorCode.VALIDATION_FAILED, "Invalid amount or reference");
        }
        boolean hasPin = rawPin != null && !rawPin.isBlank();
        if (!hasPin) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED, "PIN verification required for step-up");
        }
        Pin pin = new Pin(rawPin);
        UserAccount user = userStore.findUserById(userId)
                .orElseThrow(() -> new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED));
        if (user.isDisabled() || user.isLockedAt(Instant.now())) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }

        // Verify factor with IdP (Keycloak in prod, local adapter in dev/test).
        idp.authenticateCustomer(userId, pin.value());

        String stepUpToken = tokenIssuer.issueStepUpToken(userId, sessionId, amountSantim, reference, stepUpTtlSeconds);
        audit.record(userId.toString(), "STEP_UP", reference, requestId, "SUCCESS");
        return new StepUpResult(stepUpToken, stepUpTtlSeconds);
    }

    public record MeView(UUID userId, UUID partyRef, String kind, String language) {}
    public record DeviceView(UUID id, String name, Instant trustedAt) {}
    public record SessionView(UUID sessionId, String deviceName, Instant createdAt, boolean current) {}
    public record StepUpResult(String stepUpToken, int expiresInSeconds) {}
}
