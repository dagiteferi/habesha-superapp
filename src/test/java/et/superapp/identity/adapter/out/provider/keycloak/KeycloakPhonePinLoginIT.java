package et.superapp.identity.adapter.out.provider.keycloak;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jwt.SignedJWT;
import et.superapp.identity.application.port.out.IdentityProviderPort;
import et.superapp.identity.config.IdentityProperties;
import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import et.superapp.identity.domain.model.Language;
import et.superapp.identity.domain.model.UserKind;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.MountableFile;

/**
 * Proves real Keycloak 26.4 handles:
 * - customer login with UUID username (no phone PII in Keycloak) and 6-digit PIN
 * - expected JWT claims (sub, partyId, kind, roles, permissions, sid, exp, aud)
 * - refresh token rotation and revocation on reuse
 * - brute-force lockout after 5 wrong PINs
 * - staff realm enforcing 12+ character password and CONFIGURE_TOTP required action
 */
@Testcontainers
class KeycloakPhonePinLoginIT {

    @Container
    static final GenericContainer<?> KEYCLOAK = new GenericContainer<>("quay.io/keycloak/keycloak:26.4")
            .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
            .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", "test-admin-password-123")
            .withEnv("KEYCLOAK_CUSTOMER_CLIENT_SECRET", "test-customer-client-secret")
            .withEnv("KEYCLOAK_STAFF_CLIENT_SECRET", "test-staff-client-secret")
            .withEnv("KEYCLOAK_INTERNAL_CLIENT_SECRET", "test-internal-client-secret")
            .withCopyFileToContainer(
                    MountableFile.forHostPath(Path.of("keycloak/start-keycloak.sh").toAbsolutePath(), 0755),
                    "/opt/keycloak/start-keycloak.sh")
            .withCopyFileToContainer(
                    MountableFile.forHostPath(Path.of("keycloak/realm-superapp-customers.json").toAbsolutePath()),
                    "/opt/keycloak/realm-templates/realm-superapp-customers.json")
            .withCopyFileToContainer(
                    MountableFile.forHostPath(Path.of("keycloak/realm-superapp-staff.json").toAbsolutePath()),
                    "/opt/keycloak/realm-templates/realm-superapp-staff.json")
            .withCreateContainerCmdModifier(cmd -> cmd.withEntrypoint("/opt/keycloak/start-keycloak.sh"))
            .withExposedPorts(8080)
            .waitingFor(Wait.forHttp("/realms/superapp-customers").forStatusCode(200)
                    .withStartupTimeout(Duration.ofSeconds(180)));

    @Test
    void provesKeycloakCustomerPinLoginClaimsRotationAndStaffPolicy() throws Exception {
        String baseUrl = "http://" + KEYCLOAK.getHost() + ":" + KEYCLOAK.getMappedPort(8080);

        IdentityProperties props = new IdentityProperties(
                "test",
                UUID.fromString("00000000-0000-0000-0000-000000000001"),
                300, 300, 3, 5, 15, 900, 604800, 120, 180, 24,
                new IdentityProperties.RateLimit(5, 5),
                new IdentityProperties.Sms("fake", "http://localhost:8099", 2000, 3000),
                new IdentityProperties.Keycloak(
                        true, baseUrl,
                        "superapp-customers", "superapp-staff",
                        "identity-service", "test-customer-client-secret",
                        "identity-service-staff", "test-staff-client-secret",
                        3000, 5000),
                new IdentityProperties.Jwt(
                        baseUrl + "/realms/superapp-customers",
                        baseUrl + "/realms/superapp-staff",
                        "superapp-api", "", "", ""),
                new IdentityProperties.Crypto("", "", ""),
                new IdentityProperties.Outbox(false, 1000, 50));

        KeycloakIdentityProviderAdapter adapter = new KeycloakIdentityProviderAdapter(props);

        UUID userId = UUID.randomUUID();
        UUID partyId = UUID.randomUUID();
        String subjectId = adapter.createCustomer(userId, "482913", Language.am, UserKind.customer);
        adapter.updateUserAttributes(
                "superapp-customers", subjectId, partyId, UserKind.customer,
                List.of("PROFILE:READ", "DEVICE:MANAGE"));

        try {
            IdentityProviderPort.TokenPair login = adapter.authenticateCustomer(userId, "482913");
            runAssertions(baseUrl, adapter, userId, partyId, subjectId, login);
        } catch (Throwable t) {
            System.err.println("=== KEYCLOAK LOGS ===\n" + KEYCLOAK.getLogs());
            throw t;
        }
    }

    private void runAssertions(
            String baseUrl,
            KeycloakIdentityProviderAdapter adapter,
            UUID userId,
            UUID partyId,
            String subjectId,
            IdentityProviderPort.TokenPair login) throws Exception {
        SignedJWT jwt = SignedJWT.parse(login.accessToken());
        assertThat(jwt.getJWTClaimsSet().getSubject()).isEqualTo(subjectId);
        assertThat(jwt.getJWTClaimsSet().getAudience()).contains("superapp-api");
        assertThat(jwt.getJWTClaimsSet().getStringClaim("partyId")).isEqualTo(partyId.toString());
        assertThat(jwt.getJWTClaimsSet().getStringClaim("kind")).isEqualTo("customer");
        assertThat(jwt.getJWTClaimsSet().getStringListClaim("roles")).contains("customer");
        assertThat(jwt.getJWTClaimsSet().getStringListClaim("permissions"))
                .contains("PROFILE:READ", "DEVICE:MANAGE");
        assertThat(jwt.getJWTClaimsSet().getStringClaim("sid")).isNotBlank();
        assertThat(jwt.getJWTClaimsSet().getExpirationTime()).isNotNull();

        // Refresh rotates tokens; reusing the old refresh token must fail
        IdentityProviderPort.TokenPair rotated = adapter.refreshCustomer(login.refreshToken());
        assertThat(rotated.refreshToken()).isNotEqualTo(login.refreshToken());
        assertThatThrownBy(() -> adapter.refreshCustomer(login.refreshToken()))
                .isInstanceOf(IdentityException.class)
                .extracting("code").isEqualTo(ErrorCode.AUTHENTICATION_REQUIRED);

        // Least-privilege service account CANNOT access the master realm
        String customerSaToken = fetchServiceAccountToken(
                baseUrl, "superapp-customers", "identity-service", "test-customer-client-secret");
        assertThatThrownBy(() -> RestClient.create(baseUrl).get()
                .uri("/admin/realms/master/users")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + customerSaToken)
                .retrieve()
                .toBodilessEntity())
                .isInstanceOf(org.springframework.web.client.HttpClientErrorException.Forbidden.class);

        // Staff user gets CONFIGURE_TOTP & UPDATE_PASSWORD required actions, and <12 char password is rejected
        String staffSubject = adapter.createStaffUser(
                UUID.randomUUID(), "reviewer@example.com",
                List.of("REVIEWER"), List.of("REVIEW:CLAIM", "REVIEW:DECIDE"));
        assertThat(staffSubject).isNotBlank();
        String staffSaToken = fetchServiceAccountToken(
                baseUrl, "superapp-staff", "identity-service-staff", "test-staff-client-secret");
        RestClient staffClient = RestClient.create(baseUrl);
        @SuppressWarnings("unchecked")
        java.util.Map<String, Object> staffRep = staffClient.get()
                .uri("/admin/realms/superapp-staff/users/{id}", staffSubject)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + staffSaToken)
                .retrieve()
                .body(java.util.Map.class);
        @SuppressWarnings("unchecked")
        List<String> requiredActions = (List<String>) staffRep.get("requiredActions");
        assertThat(requiredActions).containsExactlyInAnyOrder("CONFIGURE_TOTP", "UPDATE_PASSWORD");
        assertThatThrownBy(() -> staffClient.put()
                .uri("/admin/realms/superapp-staff/users/{id}/reset-password", staffSubject)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + staffSaToken)
                .contentType(MediaType.APPLICATION_JSON)
                .body(java.util.Map.of("type", "password", "value", "123456", "temporary", false))
                .retrieve()
                .toBodilessEntity())
                .isInstanceOf(org.springframework.web.client.HttpClientErrorException.BadRequest.class);

        // Wrong PIN 5 times triggers Keycloak brute force protection (6th with right PIN also refused)
        for (int i = 0; i < 5; i++) {
            assertThatThrownBy(() -> adapter.authenticateCustomer(userId, "000000"))
                    .isInstanceOf(IdentityException.class)
                    .extracting("code").isEqualTo(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        assertThatThrownBy(() -> adapter.authenticateCustomer(userId, "482913"))
                .isInstanceOf(IdentityException.class)
                .extracting("code").isEqualTo(ErrorCode.AUTHENTICATION_REQUIRED);
    }

    private String fetchServiceAccountToken(String baseUrl, String realm, String clientId, String secret) {
        RestClient client = RestClient.create(baseUrl);
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "client_credentials");
        form.add("client_id", clientId);
        form.add("client_secret", secret);
        @SuppressWarnings("unchecked")
        var tokenResp = client.post()
                .uri("/realms/{realm}/protocol/openid-connect/token", realm)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .body(java.util.Map.class);
        return String.valueOf(tokenResp.get("access_token"));
    }
}
