package et.superapp.identity.application.port.out;

import et.superapp.identity.domain.model.Language;
import et.superapp.identity.domain.model.UserKind;
import java.util.List;
import java.util.UUID;

/**
 * Port over the identity provider (Keycloak in production, configured local adapter in unit tests).
 * Usernames stored in Keycloak are internal UUIDs so raw phone numbers never enter Keycloak logs.
 */
public interface IdentityProviderPort {

    /** Creates a customer login in the customer realm and returns the Keycloak subject ID. */
    String createCustomer(UUID userId, String pin, Language language, UserKind kind);

    /** Authenticates a customer using their userId and PIN via OIDC password grant. */
    TokenPair authenticateCustomer(UUID userId, String pin);

    /** Refreshes a token pair via OIDC refresh_token grant. */
    TokenPair refreshCustomer(String externalRefreshToken);

    /** Revokes a specific session in Keycloak. */
    void revokeSession(String realm, String externalSessionId);

    /** Revokes all active sessions for a user in Keycloak. */
    void revokeAllUserSessions(String realm, String subjectId);

    /** Updates a customer's PIN credential. */
    void updateCustomerPin(String subjectId, String newPin);

    /** Syncs non-PII attributes (partyId, kind, permissions) to Keycloak user profile. */
    void updateUserAttributes(String realm, String subjectId, UUID partyRef, UserKind kind, List<String> permissions);

    /** Enables or disables the user inside Keycloak. */
    void setUserEnabled(String realm, String subjectId, boolean enabled);

    /** Creates a staff user in the staff realm with mandatory MFA (CONFIGURE_TOTP) and 12+ char policy. */
    String createStaffUser(UUID userId, String email, List<String> roles, List<String> permissions);

    /** Replaces realm roles and permissions on a staff user. */
    void updateStaffRoles(String subjectId, List<String> roles, List<String> permissions);

    record TokenPair(String accessToken, String refreshToken, int expiresIn, String externalSessionId) {}
}
