package et.superapp.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.nimbusds.jwt.SignedJWT;
import et.superapp.identity.adapter.out.provider.sms.FakeSmsSenderAdapter;
import et.superapp.identity.adapter.out.ratelimit.InMemorySlidingWindowRateLimiter;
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
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@ActiveProfiles("test")
@SpringBootTest(properties = {
        "identity.keycloak.enabled=false",
        "identity.outbox.enabled=false",
        "identity.sms.mode=fake",
        "spring.kafka.bootstrap-servers=localhost:19092"
})
@AutoConfigureMockMvc
@Testcontainers
class DeviceSessionStepUpIntegrationTest {

    private static final Pattern CODE_PATTERN = Pattern.compile("(\\d{6})");

    @Container
    @ServiceConnection
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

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
    void profileDevicesSessionsStepUpAndCrossUserIsolation() throws Exception {
        JsonNode userA = registerUser("+251944000111", "482913", "dev-A");
        String tokenA = userA.path("accessToken").asString();
        String userIdA = userA.path("userId").asString();

        JsonNode userB = registerUser("+251944000222", "135790", "dev-B");
        String tokenB = userB.path("accessToken").asString();

        // /v1/me returns caller profile
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(userIdA))
                .andExpect(jsonPath("$.kind").value("customer"))
                .andExpect(jsonPath("$.language").value("am"));

        // List devices for A
        MvcResult devRes = mockMvc.perform(get("/v1/me/devices")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items.length()").value(1))
                .andReturn();
        String deviceIdA = mapper.readTree(devRes.getResponse().getContentAsString())
                .path("items").get(0).path("id").asString();

        // List sessions for A
        MvcResult sesRes = mockMvc.perform(get("/v1/auth/sessions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].current").value(true))
                .andReturn();
        String sessionIdA = mapper.readTree(sesRes.getResponse().getContentAsString())
                .path("items").get(0).path("sessionId").asString();

        // Cross-user isolation: B cannot delete A's device or session -> 404
        mockMvc.perform(delete("/v1/me/devices/" + deviceIdA)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenB))
                .andExpect(status().isNotFound());
        mockMvc.perform(delete("/v1/auth/sessions/" + sessionIdA)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenB))
                .andExpect(status().isNotFound());

        // Step-up returns a short-lived token bound to amountSantim & reference
        MvcResult stepRes = mockMvc.perform(post("/v1/auth/step-up")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"pin":"482913","amountSantim":150000,"reference":"PAY-20261230-001"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.expiresInSeconds").value(120))
                .andReturn();
        String stepUpToken = mapper.readTree(stepRes.getResponse().getContentAsString())
                .path("stepUpToken").asString();
        SignedJWT parsed = SignedJWT.parse(stepUpToken);
        assertThat(parsed.getJWTClaimsSet().getStringClaim("typ")).isEqualTo("step_up");
        assertThat(parsed.getJWTClaimsSet().getLongClaim("amountSantim")).isEqualTo(150000L);
        assertThat(parsed.getJWTClaimsSet().getStringClaim("reference")).isEqualTo("PAY-20261230-001");

        // A step-up token MUST NOT work as a general access token
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + stepUpToken))
                .andExpect(status().isUnauthorized());

        // Wrong PIN on step-up fails with 401
        mockMvc.perform(post("/v1/auth/step-up")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"pin":"000000","amountSantim":150000,"reference":"PAY-20261230-001"}
                                """))
                .andExpect(status().isUnauthorized());

        // Removing device A revokes A's active session immediately
        mockMvc.perform(delete("/v1/me/devices/" + deviceIdA)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenA))
                .andExpect(status().isUnauthorized());

        // Deleting non-existent session returns 404
        mockMvc.perform(delete("/v1/auth/sessions/" + UUID.randomUUID())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenB))
                .andExpect(status().isNotFound());
    }

    private JsonNode registerUser(String phone, String pin, String deviceKey) throws Exception {
        MvcResult sent = mockMvc.perform(post("/v1/auth/otp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"%s","purpose":"register","deviceKey":"%s"}
                                """.formatted(phone, deviceKey)))
                .andExpect(status().isAccepted())
                .andReturn();
        String challengeId = mapper.readTree(sent.getResponse().getContentAsString())
                .path("challengeId").asString();
        Matcher m = CODE_PATTERN.matcher(fakeSms.messagesFor(phone).getLast().text());
        assertThat(m.find()).isTrue();
        MvcResult verified = mockMvc.perform(post("/v1/auth/otp/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"challengeId":"%s","code":"%s"}
                                """.formatted(challengeId, m.group(1))))
                .andExpect(status().isOk())
                .andReturn();
        String otpToken = mapper.readTree(verified.getResponse().getContentAsString()).path("otpToken").asString();
        MvcResult reg = mockMvc.perform(post("/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"otpToken":"%s","pin":"%s","deviceKey":"%s","language":"am"}
                                """.formatted(otpToken, pin, deviceKey)))
                .andExpect(status().isCreated())
                .andReturn();
        return mapper.readTree(reg.getResponse().getContentAsString());
    }
}
