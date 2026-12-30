package et.superapp.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import et.superapp.identity.adapter.out.provider.sms.FakeSmsSenderAdapter;
import et.superapp.identity.adapter.out.ratelimit.InMemorySlidingWindowRateLimiter;
import et.superapp.identity.application.port.out.TokenIssuerPort;
import et.superapp.identity.config.IdentityProperties;
import et.superapp.identity.domain.model.UserKind;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Date;
import java.util.List;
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
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.json.JsonMapper;

@ActiveProfiles("test")
@SpringBootTest(properties = {
        "identity.keycloak.enabled=false",
        "identity.outbox.enabled=false",
        "identity.sms.mode=fake",
        "spring.kafka.bootstrap-servers=localhost:19092",
        "identity.jwt.local-signing-secret=dGVzdC1zZWNyZXQta2V5LWZvci1zZWN1cml0eS10ZXN0cy0zMmJ5dGVz"
})
@AutoConfigureMockMvc
@Testcontainers
class SecurityControlsIntegrationTest {

    private static final Pattern CODE_PATTERN = Pattern.compile("(\\d{6})");
    private static final byte[] TEST_KEY = java.util.Base64.getDecoder()
            .decode("dGVzdC1zZWNyZXQta2V5LWZvci1zZWN1cml0eS10ZXN0cy0zMmJ5dGVz");

    @Container
    @ServiceConnection
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private FakeSmsSenderAdapter fakeSms;

    @Autowired
    private InMemorySlidingWindowRateLimiter rateLimiter;

    @Autowired
    private TokenIssuerPort tokenIssuer;

    @Autowired
    private IdentityProperties properties;

    @Autowired
    private JdbcTemplate jdbc;

    private final JsonMapper mapper = JsonMapper.builder().build();

    @BeforeEach
    void reset() {
        fakeSms.clear();
        rateLimiter.clear();
    }

    @Test
    void rejectsMissingForgedExpiredWrongAudWrongIssuerAndUnsignedTokens() throws Exception {
        // Missing token -> 401 with standard error shape
        mockMvc.perform(get("/v1/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error.code").value("AUTHENTICATION_REQUIRED"))
                .andExpect(jsonPath("$.requestId").isNotEmpty())
                .andExpect(jsonPath("$.path").value("/v1/me"));

        // Unsigned alg:none JWT -> 401
        JWTClaimsSet validClaims = baseClaims(properties.jwt().issuer(), properties.jwt().audience(), 300);
        String unsigned = new PlainJWT(validClaims).serialize();
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + unsigned))
                .andExpect(status().isUnauthorized());

        // Forged token signed with wrong key -> 401
        byte[] wrongKey = new byte[32];
        new SecureRandom().nextBytes(wrongKey);
        String forged = signHs256(validClaims, wrongKey);
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + forged))
                .andExpect(status().isUnauthorized());

        // Expired token -> 401
        String expired = signHs256(baseClaims(properties.jwt().issuer(), properties.jwt().audience(), -60), TEST_KEY);
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + expired))
                .andExpect(status().isUnauthorized());

        // Wrong audience -> 401
        String wrongAud = signHs256(baseClaims(properties.jwt().issuer(), "other-api", 300), TEST_KEY);
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + wrongAud))
                .andExpect(status().isUnauthorized());

        // Wrong issuer -> 401
        String wrongIss = signHs256(baseClaims("https://evil.example/realm", properties.jwt().audience(), 300), TEST_KEY);
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + wrongIss))
                .andExpect(status().isUnauthorized());

        // Malformed token -> 401
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer not-a-jwt"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void enforcesRoleAndPermissionBoundariesOnStaffAndInternalEndpoints() throws Exception {
        String staffWithoutPerm = tokenIssuer.issueAccessToken(
                UUID.randomUUID(), null, UserKind.staff,
                List.of("SUPPORT"), List.of("USER:VIEW"), UUID.randomUUID(), 300);

        mockMvc.perform(post("/v1/staff/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + staffWithoutPerm)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"new@example.com\",\"roles\":[\"SUPPORT\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("FORBIDDEN"));

        mockMvc.perform(put("/v1/staff/users/" + UUID.randomUUID() + "/roles")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + staffWithoutPerm)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"roles\":[\"AUDITOR\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("FORBIDDEN"));

        // Unauthenticated internal endpoint -> 401
        mockMvc.perform(get("/v1/users/by-party/" + UUID.randomUUID()))
                .andExpect(status().isUnauthorized());

        // Staff without service role cannot call internal endpoints -> 403
        mockMvc.perform(get("/v1/users/by-party/" + UUID.randomUUID())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + staffWithoutPerm))
                .andExpect(status().isForbidden());
    }

    @Test
    void healthIsPublicAndRequestIdIsPropagatedAndNoSecretsLeakInPersistenceOrErrors() throws Exception {
        mockMvc.perform(get("/health"))
                .andExpect(status().isOk());

        String customReqId = UUID.randomUUID().toString();
        mockMvc.perform(post("/v1/auth/otp")
                        .header("X-Request-Id", customReqId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"phone\":\"0911234567\",\"purpose\":\"register\",\"deviceKey\":\"dev-sec\"}"))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(header().string("X-Request-Id", customReqId))
                .andExpect(jsonPath("$.requestId").value(customReqId))
                .andExpect(jsonPath("$.error.code").value("VALIDATION_FAILED"));

        // Register a user and confirm raw phone, PIN, and OTP code never appear in audit_log or outbox_event
        String phone = "+251966000999";
        String pin = "739152";
        MvcResult sent = mockMvc.perform(post("/v1/auth/otp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"phone\":\"%s\",\"purpose\":\"register\",\"deviceKey\":\"dev-sec\"}"
                                .formatted(phone)))
                .andExpect(status().isAccepted())
                .andReturn();
        String challengeId = mapper.readTree(sent.getResponse().getContentAsString())
                .path("challengeId").asString();
        Matcher m = CODE_PATTERN.matcher(fakeSms.messagesFor(phone).getLast().text());
        assertThat(m.find()).isTrue();
        String otpCode = m.group(1);

        MvcResult verified = mockMvc.perform(post("/v1/auth/otp/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"challengeId\":\"%s\",\"code\":\"%s\"}".formatted(challengeId, otpCode)))
                .andExpect(status().isOk())
                .andReturn();
        String otpToken = mapper.readTree(verified.getResponse().getContentAsString()).path("otpToken").asString();

        mockMvc.perform(post("/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"otpToken\":\"%s\",\"pin\":\"%s\",\"deviceKey\":\"dev-sec\",\"language\":\"en\"}"
                                .formatted(otpToken, pin, "dev-sec")))
                .andExpect(status().isCreated());

        List<String> auditDump = jdbc.queryForList(
                "SELECT COALESCE(actor,'') || ' ' || COALESCE(action,'') || ' ' || COALESCE(target,'') FROM audit_log",
                String.class);
        List<String> outboxDump = jdbc.queryForList("SELECT payload::text FROM outbox_event", String.class);

        for (String row : auditDump) {
            assertThat(row).doesNotContain(phone).doesNotContain(pin).doesNotContain(otpCode).doesNotContain(otpToken);
        }
        for (String row : outboxDump) {
            assertThat(row).doesNotContain(phone).doesNotContain(pin).doesNotContain(otpCode).doesNotContain(otpToken);
        }
    }

    @Test
    void invalidUuidPathReturnsBadRequest() throws Exception {
        String token = tokenIssuer.issueAccessToken(
                UUID.randomUUID(), null, UserKind.customer,
                List.of("customer"), List.of(), UUID.randomUUID(), 300);
        mockMvc.perform(delete("/v1/me/devices/not-a-uuid")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error.code").value("BAD_REQUEST"));
    }

    private JWTClaimsSet baseClaims(String issuer, String audience, long expOffsetSeconds) {
        Instant now = Instant.now();
        return new JWTClaimsSet.Builder()
                .issuer(issuer)
                .audience(audience)
                .subject(UUID.randomUUID().toString())
                .jwtID(UUID.randomUUID().toString())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(expOffsetSeconds)))
                .claim("typ", "access")
                .claim("kind", "customer")
                .claim("roles", List.of("customer"))
                .claim("permissions", List.of())
                .claim("sid", UUID.randomUUID().toString())
                .build();
    }

    private String signHs256(JWTClaimsSet claims, byte[] key) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        jwt.sign(new MACSigner(key));
        return jwt.serialize();
    }
}
