package et.superapp.identity.application.usecase;

import et.superapp.identity.application.port.out.AuditLogPort;
import et.superapp.identity.application.port.out.CryptoPort;
import et.superapp.identity.application.port.out.IdentityProviderPort;
import et.superapp.identity.application.port.out.OtpStorePort;
import et.superapp.identity.application.port.out.OutboxPort;
import et.superapp.identity.application.port.out.SessionStorePort;
import et.superapp.identity.application.port.out.TokenIssuerPort;
import et.superapp.identity.application.port.out.UserStorePort;
import et.superapp.identity.domain.event.SessionRevokedEvent;
import et.superapp.identity.domain.event.UserLockedEvent;
import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import et.superapp.identity.domain.model.OtpPurpose;
import et.superapp.identity.domain.model.UserAccount;
import et.superapp.identity.domain.model.UserStatus;
import et.superapp.identity.domain.model.vo.EmailAddress;
import et.superapp.identity.domain.model.vo.PhoneNumber;
import et.superapp.identity.domain.model.vo.Pin;
import et.superapp.identity.domain.service.RolePermissionCatalog;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AdminAndInternalService {

    private final OtpService otpService;
    private final UserStorePort userStore;
    private final SessionStorePort sessionStore;
    private final IdentityProviderPort idp;
    private final TokenIssuerPort tokenIssuer;
    private final CryptoPort crypto;
    private final OutboxPort outbox;
    private final AuditLogPort audit;
    private final JdbcTemplate jdbc;
    private final UUID tenantId;
    private final String staffRealm;
    private final int lockThreshold;
    private final Duration lockDuration;
    private final int ussdTtlSeconds;

    public AdminAndInternalService(
            OtpService otpService,
            UserStorePort userStore,
            SessionStorePort sessionStore,
            IdentityProviderPort idp,
            TokenIssuerPort tokenIssuer,
            CryptoPort crypto,
            OutboxPort outbox,
            AuditLogPort audit,
            JdbcTemplate jdbc,
            @Value("${identity.tenant-id:00000000-0000-0000-0000-000000000001}") UUID tenantId,
            @Value("${identity.keycloak.staff-realm:superapp-staff}") String staffRealm,
            @Value("${identity.lock-threshold:5}") int lockThreshold,
            @Value("${identity.lock-duration-minutes:15}") int lockDurationMinutes,
            @Value("${identity.ussd-ttl-seconds:180}") int ussdTtlSeconds) {
        this.otpService = otpService;
        this.userStore = userStore;
        this.sessionStore = sessionStore;
        this.idp = idp;
        this.tokenIssuer = tokenIssuer;
        this.crypto = crypto;
        this.outbox = outbox;
        this.audit = audit;
        this.jdbc = jdbc;
        this.tenantId = tenantId;
        this.staffRealm = staffRealm;
        this.lockThreshold = lockThreshold;
        this.lockDuration = Duration.ofMinutes(lockDurationMinutes);
        this.ussdTtlSeconds = ussdTtlSeconds;
    }

    @Transactional(noRollbackFor = IdentityException.class)
    public void resetPin(String otpToken, Pin newPin, UUID recoveryId, String requestId) {
        OtpStorePort.OtpTokenRecord verified =
                otpService.consumeOtpToken(otpToken, OtpPurpose.pin_reset, null);
        UserAccount user = userStore.findUserByPhoneHashForUpdate(verified.phoneHash())
                .orElseThrow(() -> new IdentityException(ErrorCode.NOT_FOUND));

        List<RecoveryRow> rows = jdbc.query(
                "SELECT id, user_id, status, ready_at FROM recovery_request WHERE id = ? FOR UPDATE",
                (rs, i) -> new RecoveryRow(
                        rs.getObject("id", UUID.class),
                        rs.getObject("user_id", UUID.class),
                        rs.getString("status"),
                        rs.getTimestamp("ready_at").toInstant()),
                recoveryId);
        RecoveryRow recovery = rows.stream()
                .filter(r -> r.userId().equals(user.userId()))
                .findFirst()
                .orElseThrow(() -> new IdentityException(ErrorCode.NOT_FOUND));

        Instant now = Instant.now();
        if ("completed".equals(recovery.status()) || "cancelled".equals(recovery.status())) {
            throw new IdentityException(ErrorCode.CONFLICT, "Recovery request is no longer active");
        }
        if (now.isBefore(recovery.readyAt())) {
            throw new IdentityException(ErrorCode.WAITING_PERIOD);
        }

        idp.updateCustomerPin(user.keycloakSubject(), newPin.value());
        idp.revokeAllUserSessions(user.keycloakRealm(), user.keycloakSubject());
        List<UUID> revoked = sessionStore.revokeAllSessionsForUser(user.userId(), now, "pin_reset");
        user.recordSuccess();
        userStore.saveUser(user);

        jdbc.update(
                "UPDATE recovery_request SET status = 'completed', completed_at = ?, updated_at = ? WHERE id = ?",
                Timestamp.from(now), Timestamp.from(now), recoveryId);

        if (!revoked.isEmpty()) {
            outbox.append(new SessionRevokedEvent(user.userId(), revoked, now), tenantId, recoveryId, requestId);
        }
        audit.record(user.userId().toString(), "PIN_RESET", user.userId().toString(), requestId, "SUCCESS");
    }

    @Transactional
    public UUID createStaffUser(UUID actorId, EmailAddress email, List<String> roles, String requestId) {
        RolePermissionCatalog.validateStaffRoles(roles);
        String emailHash = crypto.keyedHash(email.value());
        if (userStore.findUserByEmailHash(emailHash).isPresent()) {
            throw new IdentityException(ErrorCode.CONFLICT, "Staff user already exists");
        }
        List<String> permissions = List.copyOf(RolePermissionCatalog.permissionsForRoles(roles));
        UUID userId = UUID.randomUUID();
        String subjectId = idp.createStaffUser(userId, email.value(), roles, permissions);

        UserAccount staff = UserAccount.createStaff(
                userId, tenantId, crypto.encrypt(email.value()), emailHash, staffRealm, subjectId);
        userStore.saveUser(staff);
        userStore.replaceStaffRoles(userId, roles, actorId);

        audit.record(actorId.toString(), "STAFF_USER_CREATE", userId.toString(), requestId, "SUCCESS");
        return userId;
    }

    @Transactional
    public void updateStaffRoles(UUID actorId, UUID targetUserId, List<String> roles, String requestId) {
        RolePermissionCatalog.validateStaffRoles(roles);
        if (actorId.equals(targetUserId)) {
            audit.record(actorId.toString(), "STAFF_ROLE_ASSIGN", targetUserId.toString(), requestId, "SELF_APPROVAL");
            throw new IdentityException(ErrorCode.SELF_APPROVAL);
        }
        UserAccount staff = userStore.findUserByIdForUpdate(targetUserId)
                .orElseThrow(() -> new IdentityException(ErrorCode.NOT_FOUND));
        List<String> permissions = List.copyOf(RolePermissionCatalog.permissionsForRoles(roles));

        idp.updateStaffRoles(staff.keycloakSubject(), roles, permissions);
        idp.revokeAllUserSessions(staff.keycloakRealm(), staff.keycloakSubject());
        userStore.replaceStaffRoles(targetUserId, roles, actorId);

        Instant now = Instant.now();
        List<UUID> revoked = sessionStore.revokeAllSessionsForUser(targetUserId, now, "roles_changed");
        if (!revoked.isEmpty()) {
            outbox.append(new SessionRevokedEvent(targetUserId, revoked, now), tenantId, targetUserId, requestId);
        }
        audit.record(actorId.toString(), "STAFF_ROLE_ASSIGN", targetUserId.toString(), requestId, "SUCCESS");
    }

    public UserLookupView lookupByPhone(PhoneNumber phone) {
        String phoneHash = crypto.keyedHash(phone.value());
        UserAccount user = userStore.findUserByPhoneHash(phoneHash)
                .orElseThrow(() -> new IdentityException(ErrorCode.NOT_FOUND));
        return new UserLookupView(user.userId(), user.partyRef(), user.status().name());
    }

    public UserContactView getContact(UUID userId) {
        UserAccount user = userStore.findUserById(userId)
                .orElseThrow(() -> new IdentityException(ErrorCode.NOT_FOUND));
        if (user.phoneEnc() == null) {
            throw new IdentityException(ErrorCode.NOT_FOUND);
        }
        return new UserContactView(crypto.decrypt(user.phoneEnc()), user.language().name());
    }

    public List<UserPartyItem> findByParty(UUID partyId) {
        return userStore.findUsersByPartyRef(partyId).stream()
                .map(u -> new UserPartyItem(u.userId(), u.kind().name()))
                .toList();
    }

    @Transactional
    public void linkParty(String actor, UUID userId, UUID partyRef, String requestId) {
        UserAccount user = userStore.findUserByIdForUpdate(userId)
                .orElseThrow(() -> new IdentityException(ErrorCode.NOT_FOUND));
        user.linkParty(partyRef);
        userStore.saveUser(user);
        idp.updateUserAttributes(
                user.keycloakRealm(), user.keycloakSubject(), partyRef, user.kind(),
                List.of("PROFILE:READ", "DEVICE:MANAGE", "SESSION:MANAGE"));
        audit.record(actor, "USER_LINK_PARTY", userId.toString(), requestId, "SUCCESS");
    }

    @Transactional
    public void changeStatus(String actor, UUID userId, UserStatus status, String reason, String requestId) {
        if (reason == null || reason.isBlank() || reason.length() > 100) {
            throw new IdentityException(ErrorCode.VALIDATION_FAILED, "Reason must be 1-100 characters");
        }
        Instant now = Instant.now();
        UserAccount user = userStore.findUserByIdForUpdate(userId)
                .orElseThrow(() -> new IdentityException(ErrorCode.NOT_FOUND));
        user.changeStatus(status, now, lockDuration);
        userStore.saveUser(user);

        if (status == UserStatus.disabled || status == UserStatus.locked) {
            idp.setUserEnabled(user.keycloakRealm(), user.keycloakSubject(), status != UserStatus.disabled);
            idp.revokeAllUserSessions(user.keycloakRealm(), user.keycloakSubject());
            List<UUID> revoked = sessionStore.revokeAllSessionsForUser(userId, now, "status_" + status.name());
            if (!revoked.isEmpty()) {
                outbox.append(new SessionRevokedEvent(userId, revoked, now), tenantId, userId, requestId);
            }
            if (status == UserStatus.locked) {
                outbox.append(new UserLockedEvent(userId, user.lockedUntil()), tenantId, userId, requestId);
            }
        } else {
            idp.setUserEnabled(user.keycloakRealm(), user.keycloakSubject(), true);
        }
        audit.record(actor, "USER_STATUS_" + status.name().toUpperCase(), userId.toString(), requestId, "SUCCESS");
    }

    @Transactional(noRollbackFor = IdentityException.class)
    public UssdVerifyView verifyUssdPin(PhoneNumber phone, Pin pin, String channel, String requestId) {
        if (!"ussd".equals(channel)) {
            throw new IdentityException(ErrorCode.VALIDATION_FAILED, "Only channel 'ussd' is supported");
        }
        Instant now = Instant.now();
        String phoneHash = crypto.keyedHash(phone.value());
        Optional<UserAccount> maybeUser = userStore.findUserByPhoneHashForUpdate(phoneHash);
        if (maybeUser.isEmpty()) {
            crypto.hashSecret(pin.value());
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        UserAccount user = maybeUser.get();
        if (user.isDisabled()) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        if (user.isLockedAt(now)) {
            throw new IdentityException(ErrorCode.ACCOUNT_LOCKED);
        }
        user.clearExpiredLock(now);

        try {
            idp.authenticateCustomer(user.userId(), pin.value());
        } catch (IdentityException ex) {
            if (ex.code() == ErrorCode.DEPENDENCY_UNAVAILABLE) {
                throw ex;
            }
            boolean justLocked = user.recordFailure(now, lockThreshold, lockDuration);
            userStore.saveUser(user);
            if (justLocked) {
                outbox.append(new UserLockedEvent(user.userId(), user.lockedUntil()), tenantId, user.userId(), requestId);
                throw new IdentityException(ErrorCode.ACCOUNT_LOCKED);
            }
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }

        user.recordSuccess();
        userStore.saveUser(user);

        UUID sessionId = UUID.randomUUID();
        sessionStore.saveSession(new SessionStorePort.UserSessionRecord(
                sessionId, user.userId(), null, "USSD", "ussd", null,
                now, now.plusSeconds(ussdTtlSeconds), null, null));
        String token = tokenIssuer.issueUssdToken(user.userId(), user.partyRef(), sessionId, ussdTtlSeconds);
        audit.record(user.userId().toString(), "USSD_PIN_VERIFY", user.userId().toString(), requestId, "SUCCESS");
        return new UssdVerifyView(token, ussdTtlSeconds);
    }

    private record RecoveryRow(UUID id, UUID userId, String status, Instant readyAt) {}
    public record UserLookupView(UUID userId, UUID partyRef, String status) {}
    public record UserContactView(String phone, String language) {}
    public record UserPartyItem(UUID userId, String kind) {}
    public record UssdVerifyView(String accessToken, int expiresIn) {}
}
