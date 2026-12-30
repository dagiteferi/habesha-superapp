package et.superapp.identity.adapter.out.provider.keycloak;

import et.superapp.identity.application.port.out.CryptoPort;
import et.superapp.identity.application.port.out.IdentityProviderPort;
import et.superapp.identity.application.port.out.TokenIssuerPort;
import et.superapp.identity.config.IdentityProperties;
import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import et.superapp.identity.domain.model.Language;
import et.superapp.identity.domain.model.UserKind;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Local in-process IdentityProviderPort used ONLY under explicit {@code dev} or {@code test}
 * profiles when {@code identity.keycloak.enabled=false}.
 * Stores only slow salted PBKDF2 hashes of PINs, never plaintext.
 */
@Component
@Profile({"dev", "test"})
@ConditionalOnProperty(name = "identity.keycloak.enabled", havingValue = "false")
public class LocalIdentityProviderAdapter implements IdentityProviderPort {

    private final CryptoPort crypto;
    private final TokenIssuerPort tokenIssuer;
    private final int accessTtlSeconds;

    private final Map<String, LocalUser> users = new ConcurrentHashMap<>();
    private final Map<String, UUID> refreshToUser = new ConcurrentHashMap<>();

    public LocalIdentityProviderAdapter(
            CryptoPort crypto, TokenIssuerPort tokenIssuer, IdentityProperties properties) {
        this.crypto = crypto;
        this.tokenIssuer = tokenIssuer;
        this.accessTtlSeconds = properties.accessTtlSeconds();
    }

    @Override
    public String createCustomer(UUID userId, String pin, Language language, UserKind kind) {
        String subjectId = userId.toString();
        users.put(subjectId, new LocalUser(
                userId, crypto.hashSecret(pin), kind, null,
                List.of("PROFILE:READ", "DEVICE:MANAGE", "SESSION:MANAGE"), true));
        return subjectId;
    }

    @Override
    public TokenPair authenticateCustomer(UUID userId, String pin) {
        LocalUser user = users.get(userId.toString());
        if (user == null || !user.enabled || !crypto.verifySecret(pin, user.pinHash)) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        return issuePair(user);
    }

    @Override
    public TokenPair refreshCustomer(String externalRefreshToken) {
        UUID userId = refreshToUser.remove(externalRefreshToken);
        if (userId == null) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        LocalUser user = users.get(userId.toString());
        if (user == null || !user.enabled) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        return issuePair(user);
    }

    @Override
    public void revokeSession(String realm, String externalSessionId) {
        // Session revocation is enforced in PostgreSQL revoked_token table.
    }

    @Override
    public void revokeAllUserSessions(String realm, String subjectId) {
        refreshToUser.entrySet().removeIf(e -> e.getValue().toString().equals(subjectId));
    }

    @Override
    public void updateCustomerPin(String subjectId, String newPin) {
        LocalUser user = users.get(subjectId);
        if (user != null) {
            user.pinHash = crypto.hashSecret(newPin);
        }
    }

    @Override
    public void updateUserAttributes(
            String realm, String subjectId, UUID partyRef, UserKind kind, List<String> permissions) {
        LocalUser user = users.get(subjectId);
        if (user != null) {
            user.partyRef = partyRef;
            user.kind = kind;
            if (permissions != null) {
                user.permissions = List.copyOf(permissions);
            }
        }
    }

    @Override
    public void setUserEnabled(String realm, String subjectId, boolean enabled) {
        LocalUser user = users.get(subjectId);
        if (user != null) {
            user.enabled = enabled;
        }
    }

    @Override
    public String createStaffUser(UUID userId, String email, List<String> roles, List<String> permissions) {
        String subjectId = userId.toString();
        users.put(subjectId, new LocalUser(
                userId, null, UserKind.staff, null, List.copyOf(permissions), true));
        return subjectId;
    }

    @Override
    public void updateStaffRoles(String subjectId, List<String> roles, List<String> permissions) {
        LocalUser user = users.get(subjectId);
        if (user != null) {
            user.permissions = List.copyOf(permissions);
        }
    }

    private TokenPair issuePair(LocalUser user) {
        UUID sid = UUID.randomUUID();
        String access = tokenIssuer.issueAccessToken(
                user.userId, user.partyRef, user.kind,
                List.of(user.kind.name()), user.permissions, sid, accessTtlSeconds);
        String refresh = crypto.randomOpaqueToken();
        refreshToUser.put(refresh, user.userId);
        return new TokenPair(access, refresh, accessTtlSeconds, sid.toString());
    }

    private static final class LocalUser {
        final UUID userId;
        volatile String pinHash;
        volatile UserKind kind;
        volatile UUID partyRef;
        volatile List<String> permissions;
        volatile boolean enabled;

        LocalUser(UUID userId, String pinHash, UserKind kind, UUID partyRef, List<String> permissions, boolean enabled) {
            this.userId = userId;
            this.pinHash = pinHash;
            this.kind = kind;
            this.partyRef = partyRef;
            this.permissions = permissions;
            this.enabled = enabled;
        }
    }
}
