package et.superapp.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.nimbusds.jwt.SignedJWT;
import et.superapp.identity.adapter.out.provider.sms.FakeSmsSenderAdapter;
import et.superapp.identity.adapter.out.ratelimit.InMemorySlidingWindowRateLimiter;
import et.superapp.identity.application.port.out.TokenIssuerPort;
import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import et.superapp.identity.domain.model.UserKind;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * End-to-end integration tests running the Spring Boot app with real Keycloak 26.4 enabled
 * (NO local identity provider, NO locally forged access tokens).
 */
@ActiveProfiles("test")
@SpringBootTest(properties = {
        "identity.keycloak.enabled=true",
        "identity.outbox.enabled=false",
        "identity.sms.mode=fake",
        "spring.kafka.bootstrap-servers=localhost:19092"
})
@AutoConfigureMockMvc
@Testcontainers
class KeycloakSecurityFlowsIT {

    private static final Pattern CODE_PATTERN = Pattern.compile("(\\d{6})");

    @Container
    @ServiceConnection
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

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

    @DynamicPropertySource
    static void keycloakProperties(DynamicPropertyRegistry registry) {
        String baseUrl = keycloakBaseUrl();
        registry.add("identity.keycloak.base-url", () -> baseUrl);
        registry.add("identity.keycloak.customer-realm", () -> "superapp-customers");
        registry.add("identity.keycloak.staff-realm", () -> "superapp-staff");
        registry.add("identity.keycloak.customer-client-id", () -> "identity-service");
        registry.add("identity.keycloak.customer-client-secret", () -> "test-customer-client-secret");
        registry.add("identity.keycloak.staff-client-id", () -> "identity-service-staff");
        registry.add("identity.keycloak.staff-client-secret", () -> "test-staff-client-secret");
        registry.add("identity.jwt.issuer", () -> baseUrl + "/realms/superapp-customers");
        registry.add("identity.jwt.staff-issuer", () -> baseUrl + "/realms/superapp-staff");
        registry.add("identity.jwt.audience", () -> "superapp-api");
        registry.add("identity.jwt.jwks-url",
                () -> baseUrl + "/realms/superapp-customers/protocol/openid-connect/certs");
        registry.add("identity.jwt.staff-jwks-url",
                () -> baseUrl + "/realms/superapp-staff/protocol/openid-connect/certs");
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private FakeSmsSenderAdapter fakeSms;

    @Autowired
    private InMemorySlidingWindowRateLimiter rateLimiter;

    @Autowired
    private TokenIssuerPort tokenIssuer;

    private final JsonMapper mapper = JsonMapper.builder().build();

    @BeforeEach
    void reset() {
        fakeSms.clear();
        rateLimiter.clear();
    }

    @Test
    void realKeycloakServiceAccountTokenCanCallInternalEndpointsAndCustomerTokenCannot() throws Exception {
        String phone = "+251977000111";
        JsonNode reg = registerCustomer(phone, "482913", "kc-dev-1");
        String userId = reg.path("userId").asString();
        String customerToken = reg.path("accessToken").asString();

        // Confirm the customer access token is a real Keycloak RS256 JWT
        SignedJWT parsedCustomer = SignedJWT.parse(customerToken);
        assertThat(parsedCustomer.getHeader().getAlgorithm().getName()).isEqualTo("RS256");

        // Customer RS256 token works on /v1/me
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + customerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(userId));

        // Customer RS256 token is forbidden on internal /v1/users/**
        mockMvc.perform(post("/v1/users/lookup")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + customerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"phone\":\"%s\"}".formatted(phone)))
                .andExpect(status().isForbidden());

        // Obtain a real RS256 client_credentials token from Keycloak internal-service-client
        String serviceToken = fetchClientCredentialsToken(
                "superapp-customers", "internal-service-client", "test-internal-client-secret");
        SignedJWT parsedService = SignedJWT.parse(serviceToken);
        assertThat(parsedService.getHeader().getAlgorithm().getName()).isEqualTo("RS256");
        assertThat(parsedService.getJWTClaimsSet().getStringListClaim("roles")).contains("service");
        assertThat(parsedService.getJWTClaimsSet().getStringClaim("kind")).isEqualTo("service");
        assertThat(parsedService.getJWTClaimsSet().getAudience()).contains("superapp-api");

        // Internal endpoints accept the real Keycloak service token
        mockMvc.perform(post("/v1/users/lookup")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"phone\":\"%s\"}".formatted(phone)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(userId))
                .andExpect(jsonPath("$.status").value("active"));

        mockMvc.perform(get("/v1/users/" + userId + "/contact")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.phone").value(phone))
                .andExpect(jsonPath("$.language").value("am"));

        UUID partyId = UUID.randomUUID();
        mockMvc.perform(put("/v1/users/" + userId + "/party")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"partyRef\":\"%s\"}".formatted(partyId)))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/v1/users/by-party/" + partyId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userIds[0].userId").value(userId));
    }

    @Test
    void realKeycloakStaffRealmTokenIsAcceptedAndCustomerTokenIsForbiddenOnStaffEndpoints() throws Exception {
        String staffToken = createStaffAdminAndFetchRealKeycloakToken();
        SignedJWT parsedStaff = SignedJWT.parse(staffToken);
        assertThat(parsedStaff.getHeader().getAlgorithm().getName()).isEqualTo("RS256");
        assertThat(parsedStaff.getJWTClaimsSet().getIssuer())
                .isEqualTo(keycloakBaseUrl() + "/realms/superapp-staff");
        assertThat(parsedStaff.getJWTClaimsSet().getStringListClaim("permissions"))
                .contains("USER:CREATE", "USER:ASSIGN");
        String staffSub = parsedStaff.getJWTClaimsSet().getSubject();

        // Staff RS256 token can create another staff user
        MvcResult created = mockMvc.perform(post("/v1/staff/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + staffToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"analyst@example.com\",\"roles\":[\"FRAUD_ANALYST\"]}"))
                .andExpect(status().isCreated())
                .andReturn();
        String newStaffId = mapper.readTree(created.getResponse().getContentAsString()).path("userId").asString();

        // Staff can update another staff user's roles
        mockMvc.perform(put("/v1/staff/users/" + newStaffId + "/roles")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + staffToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"roles\":[\"SUPPORT\",\"AUDITOR\"]}"))
                .andExpect(status().isNoContent());

        // Staff cannot change own roles -> 403 SELF_APPROVAL
        mockMvc.perform(put("/v1/staff/users/" + staffSub + "/roles")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + staffToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"roles\":[\"AUDITOR\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("SELF_APPROVAL"));

        // Customer RS256 token is forbidden on staff endpoints
        JsonNode cust = registerCustomer("+251977000222", "482913", "kc-dev-2");
        mockMvc.perform(post("/v1/staff/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + cust.path("accessToken").asString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"blocked@example.com\",\"roles\":[\"SUPPORT\"]}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void ussdAndStepUpTokensWorkWithRealKeycloakEnabled() throws Exception {
        String phone = "+251977000333";
        JsonNode cust = registerCustomer(phone, "482913", "kc-dev-3");
        UUID userId = UUID.fromString(cust.path("userId").asString());
        String customerToken = cust.path("accessToken").asString();
        String serviceToken = fetchClientCredentialsToken(
                "superapp-customers", "internal-service-client", "test-internal-client-secret");

        // 1. USSD PIN verify called with a REAL Keycloak service token returns an Identity-signed USSD JWT
        MvcResult ussdRes = mockMvc.perform(post("/v1/users/pin/verify")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"phone\":\"%s\",\"pin\":\"482913\",\"channel\":\"ussd\"}".formatted(phone)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.expiresIn").value(180))
                .andReturn();
        String ussdToken = mapper.readTree(ussdRes.getResponse().getContentAsString())
                .path("accessToken").asString();
        SignedJWT parsedUssd = SignedJWT.parse(ussdToken);
        assertThat(parsedUssd.getHeader().getKeyID()).isEqualTo(TokenIssuerPort.INTERNAL_KEY_ID);
        assertThat(parsedUssd.getJWTClaimsSet().getStringClaim("typ")).isEqualTo("ussd_access");

        // 2. USSD token MUST be accepted by this service even while Keycloak JWKS verification is ON
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + ussdToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(userId.toString()))
                .andExpect(jsonPath("$.kind").value("customer"));

        // 3. Step-up token issued using real Keycloak customer token
        MvcResult stepRes = mockMvc.perform(post("/v1/auth/step-up")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + customerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"pin\":\"482913\",\"amountSantim\":250000,\"reference\":\"PAY-KC-001\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.expiresInSeconds").value(120))
                .andReturn();
        String stepUpToken = mapper.readTree(stepRes.getResponse().getContentAsString())
                .path("stepUpToken").asString();

        // Step-up verifies strictly for matching user, amount, and reference
        tokenIssuer.verifyStepUpToken(stepUpToken, userId, 250000L, "PAY-KC-001");
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        tokenIssuer.verifyStepUpToken(stepUpToken, userId, 999999L, "PAY-KC-001"))
                .isInstanceOf(IdentityException.class)
                .extracting("code").isEqualTo(ErrorCode.AUTHENTICATION_REQUIRED);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        tokenIssuer.verifyStepUpToken(stepUpToken, userId, 250000L, "OTHER-REF"))
                .isInstanceOf(IdentityException.class)
                .extracting("code").isEqualTo(ErrorCode.AUTHENTICATION_REQUIRED);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        tokenIssuer.verifyStepUpToken(stepUpToken, UUID.randomUUID(), 250000L, "PAY-KC-001"))
                .isInstanceOf(IdentityException.class)
                .extracting("code").isEqualTo(ErrorCode.AUTHENTICATION_REQUIRED);

        // Step-up token MUST be refused as a general Bearer access token
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + stepUpToken))
                .andExpect(status().isUnauthorized());

        // 4. An HS256 "access" token MUST be refused when Keycloak is enabled
        String localAccess = tokenIssuer.issueAccessToken(
                userId, null, UserKind.customer,
                java.util.List.of("customer"), java.util.List.of(), UUID.randomUUID(), 300);
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + localAccess))
                .andExpect(status().isUnauthorized());

        // 5. Disabling user via real Keycloak service token immediately revokes the USSD token
        mockMvc.perform(post("/v1/users/" + userId + "/status")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"disabled\",\"reason\":\"Security check\"}"))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + ussdToken))
                .andExpect(status().isUnauthorized());
    }

    /**
     * Test-only helper: adds a temporary direct-grant client in superapp-staff ONLY inside the
     * throwaway Testcontainers instance so realm-superapp-staff.json stays locked down.
     */
    private String createStaffAdminAndFetchRealKeycloakToken() {
        RestClient client = RestClient.create(keycloakBaseUrl());
        String adminToken = fetchPasswordToken(
                "master", "admin-cli", null, "admin", "test-admin-password-123");

        String testClientSecret = "test-staff-client-secret";
        Map<String, Object> testClient = Map.of(
                "clientId", "staff-it-direct-client",
                "enabled", true,
                "protocol", "openid-connect",
                "publicClient", false,
                "secret", testClientSecret,
                "directAccessGrantsEnabled", true,
                "standardFlowEnabled", false,
                "fullScopeAllowed", true,
                "protocolMappers", java.util.List.of(
                        Map.of(
                                "name", "aud",
                                "protocol", "openid-connect",
                                "protocolMapper", "oidc-audience-mapper",
                                "config", Map.of(
                                        "included.custom.audience", "superapp-api",
                                        "id.token.claim", "false",
                                        "access.token.claim", "true")),
                        Map.of(
                                "name", "kind",
                                "protocol", "openid-connect",
                                "protocolMapper", "oidc-usermodel-attribute-mapper",
                                "config", Map.of(
                                        "user.attribute", "kind",
                                        "claim.name", "kind",
                                        "jsonType.label", "String",
                                        "id.token.claim", "false",
                                        "access.token.claim", "true")),
                        Map.of(
                                "name", "roles",
                                "protocol", "openid-connect",
                                "protocolMapper", "oidc-usermodel-realm-role-mapper",
                                "config", Map.of(
                                        "multivalued", "true",
                                        "claim.name", "roles",
                                        "jsonType.label", "String",
                                        "id.token.claim", "false",
                                        "access.token.claim", "true")),
                        Map.of(
                                "name", "permissions",
                                "protocol", "openid-connect",
                                "protocolMapper", "oidc-usermodel-attribute-mapper",
                                "config", Map.of(
                                        "user.attribute", "permissions",
                                        "claim.name", "permissions",
                                        "jsonType.label", "String",
                                        "multivalued", "true",
                                        "id.token.claim", "false",
                                        "access.token.claim", "true"))));
        client.post()
                .uri("/admin/realms/superapp-staff/clients")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                .contentType(MediaType.APPLICATION_JSON)
                .body(testClient)
                .retrieve()
                .toBodilessEntity();

        Map<String, Object> staffUser = Map.of(
                "username", "staff-admin-it",
                "email", "staff-admin-it@example.com",
                "enabled", true,
                "emailVerified", true,
                "attributes", Map.of(
                        "kind", java.util.List.of("staff"),
                        "permissions", java.util.List.of("USER:CREATE", "USER:ASSIGN", "USER:VIEW")),
                "credentials", java.util.List.of(Map.of(
                        "type", "password",
                        "value", "StrongStaffPass!2026",
                        "temporary", false)));
        var resp = client.post()
                .uri("/admin/realms/superapp-staff/users")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                .contentType(MediaType.APPLICATION_JSON)
                .body(staffUser)
                .retrieve()
                .toBodilessEntity();
        String path = resp.getHeaders().getLocation().getPath();
        String userId = path.substring(path.lastIndexOf('/') + 1);

        @SuppressWarnings("unchecked")
        Map<String, Object> roleRep = client.get()
                .uri("/admin/realms/superapp-staff/roles/USER_ADMIN")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                .retrieve()
                .body(Map.class);
        client.post()
                .uri("/admin/realms/superapp-staff/users/{id}/role-mappings/realm", userId)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                .contentType(MediaType.APPLICATION_JSON)
                .body(java.util.List.of(roleRep))
                .retrieve()
                .toBodilessEntity();

        return fetchPasswordToken(
                "superapp-staff", "staff-it-direct-client", testClientSecret,
                "staff-admin-it", "StrongStaffPass!2026");
    }

    private static String fetchPasswordToken(
            String realm, String clientId, String clientSecret, String username, String password) {
        RestClient client = RestClient.create(keycloakBaseUrl());
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "password");
        form.add("client_id", clientId);
        if (clientSecret != null && !clientSecret.isBlank()) {
            form.add("client_secret", clientSecret);
        }
        form.add("username", username);
        form.add("password", password);
        @SuppressWarnings("unchecked")
        Map<String, Object> body = client.post()
                .uri("/realms/{realm}/protocol/openid-connect/token", realm)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .body(Map.class);
        return String.valueOf(body.get("access_token"));
    }

    private JsonNode registerCustomer(String phone, String pin, String deviceKey) throws Exception {
        MvcResult sent = mockMvc.perform(post("/v1/auth/otp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"phone\":\"%s\",\"purpose\":\"register\",\"deviceKey\":\"%s\"}"
                                .formatted(phone, deviceKey)))
                .andExpect(status().isAccepted())
                .andReturn();
        String challengeId = mapper.readTree(sent.getResponse().getContentAsString())
                .path("challengeId").asString();
        Matcher m = CODE_PATTERN.matcher(fakeSms.messagesFor(phone).getLast().text());
        assertThat(m.find()).isTrue();
        MvcResult verified = mockMvc.perform(post("/v1/auth/otp/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"challengeId\":\"%s\",\"code\":\"%s\"}".formatted(challengeId, m.group(1))))
                .andExpect(status().isOk())
                .andReturn();
        String otpToken = mapper.readTree(verified.getResponse().getContentAsString()).path("otpToken").asString();
        MvcResult reg = mockMvc.perform(post("/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"otpToken\":\"%s\",\"pin\":\"%s\",\"deviceKey\":\"%s\",\"language\":\"am\"}"
                                .formatted(otpToken, pin, deviceKey)))
                .andExpect(status().isCreated())
                .andReturn();
        return mapper.readTree(reg.getResponse().getContentAsString());
    }

    private static String fetchClientCredentialsToken(String realm, String clientId, String secret) {
        RestClient client = RestClient.create(keycloakBaseUrl());
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "client_credentials");
        form.add("client_id", clientId);
        form.add("client_secret", secret);
        @SuppressWarnings("unchecked")
        Map<String, Object> body = client.post()
                .uri("/realms/{realm}/protocol/openid-connect/token", realm)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .body(Map.class);
        return String.valueOf(body.get("access_token"));
    }

    private static String keycloakBaseUrl() {
        return "http://" + KEYCLOAK.getHost() + ":" + KEYCLOAK.getMappedPort(8080);
    }
}
