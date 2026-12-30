package et.superapp.identity.domain.model;

import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public final class UserAccount {
    private final UUID userId;
    private final UUID tenantId;
    private final byte[] phoneEnc;
    private final String phoneHash;
    private final byte[] emailEnc;
    private final String emailHash;
    private UUID partyRef;
    private final UserKind kind;
    private UserStatus status;
    private int failedAttempts;
    private Instant lockedUntil;
    private Language language;
    private final String keycloakRealm;
    private String keycloakSubject;

    public UserAccount(
            UUID userId,
            UUID tenantId,
            byte[] phoneEnc,
            String phoneHash,
            byte[] emailEnc,
            String emailHash,
            UUID partyRef,
            UserKind kind,
            UserStatus status,
            int failedAttempts,
            Instant lockedUntil,
            Language language,
            String keycloakRealm,
            String keycloakSubject) {
        this.userId = Objects.requireNonNull(userId, "userId");
        this.tenantId = Objects.requireNonNull(tenantId, "tenantId");
        this.phoneEnc = phoneEnc == null ? null : phoneEnc.clone();
        this.phoneHash = phoneHash;
        this.emailEnc = emailEnc == null ? null : emailEnc.clone();
        this.emailHash = emailHash;
        this.partyRef = partyRef;
        this.kind = Objects.requireNonNull(kind, "kind");
        this.status = Objects.requireNonNull(status, "status");
        this.failedAttempts = Math.max(0, failedAttempts);
        this.lockedUntil = lockedUntil;
        this.language = Objects.requireNonNull(language, "language");
        this.keycloakRealm = Objects.requireNonNull(keycloakRealm, "keycloakRealm");
        this.keycloakSubject = keycloakSubject;
    }

    public static UserAccount registerCustomer(
            UUID userId,
            UUID tenantId,
            byte[] phoneEnc,
            String phoneHash,
            Language language,
            String keycloakRealm,
            String keycloakSubject) {
        return new UserAccount(
                userId, tenantId, phoneEnc, phoneHash, null, null,
                null, UserKind.customer, UserStatus.active, 0, null,
                language, keycloakRealm, keycloakSubject);
    }

    public static UserAccount createStaff(
            UUID userId,
            UUID tenantId,
            byte[] emailEnc,
            String emailHash,
            String keycloakRealm,
            String keycloakSubject) {
        return new UserAccount(
                userId, tenantId, null, null, emailEnc, emailHash,
                null, UserKind.staff, UserStatus.active, 0, null,
                Language.en, keycloakRealm, keycloakSubject);
    }

    public boolean isLockedAt(Instant now) {
        if (status == UserStatus.locked) {
            if (lockedUntil == null) {
                return true;
            }
            return now.isBefore(lockedUntil);
        }
        return false;
    }

    public boolean isDisabled() {
        return status == UserStatus.disabled;
    }

    public void clearExpiredLock(Instant now) {
        if (status == UserStatus.locked && lockedUntil != null && !now.isBefore(lockedUntil)) {
            this.status = UserStatus.active;
            this.failedAttempts = 0;
            this.lockedUntil = null;
        }
    }

    /** Records a failed login/PIN attempt. Returns true if this attempt transitioned the account into locked state. */
    public boolean recordFailure(Instant now, int threshold, Duration lockDuration) {
        clearExpiredLock(now);
        this.failedAttempts++;
        if (this.failedAttempts >= threshold) {
            this.status = UserStatus.locked;
            this.lockedUntil = now.plus(lockDuration);
            return true;
        }
        return false;
    }

    public void recordSuccess() {
        this.failedAttempts = 0;
        if (this.status == UserStatus.locked) {
            this.status = UserStatus.active;
        }
        this.lockedUntil = null;
    }

    public void linkParty(UUID newPartyRef) {
        Objects.requireNonNull(newPartyRef, "partyRef");
        if (this.partyRef != null && !this.partyRef.equals(newPartyRef)) {
            throw new IdentityException(ErrorCode.CONFLICT, "User is already linked to a different party");
        }
        this.partyRef = newPartyRef;
    }

    public void changeStatus(UserStatus newStatus, Instant now, Duration defaultLockDuration) {
        Objects.requireNonNull(newStatus, "status");
        this.status = newStatus;
        if (newStatus == UserStatus.active) {
            this.failedAttempts = 0;
            this.lockedUntil = null;
        } else if (newStatus == UserStatus.locked && this.lockedUntil == null) {
            this.lockedUntil = now.plus(defaultLockDuration);
        }
    }

    public void setKeycloakSubject(String keycloakSubject) {
        this.keycloakSubject = keycloakSubject;
    }

    public UUID userId() { return userId; }
    public UUID tenantId() { return tenantId; }
    public byte[] phoneEnc() { return phoneEnc == null ? null : phoneEnc.clone(); }
    public String phoneHash() { return phoneHash; }
    public byte[] emailEnc() { return emailEnc == null ? null : emailEnc.clone(); }
    public String emailHash() { return emailHash; }
    public UUID partyRef() { return partyRef; }
    public UserKind kind() { return kind; }
    public UserStatus status() { return status; }
    public int failedAttempts() { return failedAttempts; }
    public Instant lockedUntil() { return lockedUntil; }
    public Language language() { return language; }
    public String keycloakRealm() { return keycloakRealm; }
    public String keycloakSubject() { return keycloakSubject; }
}
