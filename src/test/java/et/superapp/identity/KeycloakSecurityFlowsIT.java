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
            .withCopyFileToContainer(
                    MountableFile.forHostPath(Path.of("keycloak/realm-superapp-customers.json").toAbsolutePath()),
                    "/opt/keycloak/data/import/realm-superapp-customers.json")
            .withCopyFileToContainer(
                    MountableFile.forHostPath(Path.of("keycloak/realm-superapp-staff.json").toAbsolutePath()),
                    "/opt/keycloak/data/import/realm-superapp-staff.json")
            .withCommand("start-dev", "--import-realm")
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
        registry.add("identity.keycloak.customer-client-secret", () -> "change-me-in-openbao");
        registry.add("identity.keycloak.staff-client-id", () -> "identity-service-staff");
        registry.add("identity.keycloak.staff-client-secret", () -> "change-me-in-openbao");
        registry.add("identity.jwt.issuer", () -> baseUrl + "/realms/superapp-customers");
        registry.add("identity.jwt.staff-issuer", () -> baseUrl + "/realms/superapp-staff");
        registry.add("identity.jwt.audience", () -> "superapp-api");
        registry.add("identity.jwt.jwks-url",
                () -> baseUrl + "/realms/superapp-customers/protocol/openid-connect/certs");
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private FakeSmsSenderAdapter fakeSms;

    @Autowired
    private InMemorySlidingWindowRateLimiter rateLimiter;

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
                "superapp-customers", "internal-service-client", "change-me-in-openbao");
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
