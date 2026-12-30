package et.superapp.identity.adapter.out.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "user_account")
public class UserAccountEntity {
    @Id
    @Column(name = "user_id")
    private UUID userId;

    @Column(name = "tenant_id", nullable = false)
    private UUID tenantId;

    @Column(name = "phone_enc")
    private byte[] phoneEnc;

    @Column(name = "phone_hash")
    private String phoneHash;

    @Column(name = "email_enc")
    private byte[] emailEnc;

    @Column(name = "email_hash")
    private String emailHash;

    @Column(name = "party_ref")
    private UUID partyRef;

    @Column(name = "kind", nullable = false)
    private String kind;

    @Column(name = "status", nullable = false)
    private String status;

    @Column(name = "failed_attempts", nullable = false)
    private int failedAttempts;

    @Column(name = "locked_until")
    private Instant lockedUntil;

    @Column(name = "language", nullable = false)
    private String language;

    @Column(name = "keycloak_realm", nullable = false)
    private String keycloakRealm;

    @Column(name = "keycloak_subject")
    private String keycloakSubject;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected UserAccountEntity() {}

    public UserAccountEntity(
            UUID userId, UUID tenantId, byte[] phoneEnc, String phoneHash,
            byte[] emailEnc, String emailHash, UUID partyRef, String kind,
            String status, int failedAttempts, Instant lockedUntil,
            String language, String keycloakRealm, String keycloakSubject, Instant now) {
        this.userId = userId;
        this.tenantId = tenantId;
        this.phoneEnc = phoneEnc;
        this.phoneHash = phoneHash;
        this.emailEnc = emailEnc;
        this.emailHash = emailHash;
        this.partyRef = partyRef;
        this.kind = kind;
        this.status = status;
        this.failedAttempts = failedAttempts;
        this.lockedUntil = lockedUntil;
        this.language = language;
        this.keycloakRealm = keycloakRealm;
        this.keycloakSubject = keycloakSubject;
        this.createdAt = now;
        this.updatedAt = now;
    }

    public UUID getUserId() { return userId; }
    public UUID getTenantId() { return tenantId; }
    public byte[] getPhoneEnc() { return phoneEnc; }
    public String getPhoneHash() { return phoneHash; }
    public byte[] getEmailEnc() { return emailEnc; }
    public String getEmailHash() { return emailHash; }
    public UUID getPartyRef() { return partyRef; }
    public void setPartyRef(UUID partyRef) { this.partyRef = partyRef; }
    public String getKind() { return kind; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public int getFailedAttempts() { return failedAttempts; }
    public void setFailedAttempts(int failedAttempts) { this.failedAttempts = failedAttempts; }
    public Instant getLockedUntil() { return lockedUntil; }
    public void setLockedUntil(Instant lockedUntil) { this.lockedUntil = lockedUntil; }
    public String getLanguage() { return language; }
    public String getKeycloakRealm() { return keycloakRealm; }
    public String getKeycloakSubject() { return keycloakSubject; }
    public void setKeycloakSubject(String keycloakSubject) { this.keycloakSubject = keycloakSubject; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
