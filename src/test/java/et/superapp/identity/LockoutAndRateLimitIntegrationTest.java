package et.superapp.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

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
        "identity.rate-limit.otp-per-minute=5",
        "identity.rate-limit.login-per-minute=10",
        "spring.kafka.bootstrap-servers=localhost:19092"
})
@AutoConfigureMockMvc
@Testcontainers
class LockoutAndRateLimitIntegrationTest {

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

    @Autowired
    private JdbcTemplate jdbc;

    private final JsonMapper mapper = JsonMapper.builder().build();

    @BeforeEach
    void reset() {
        fakeSms.clear();
        rateLimiter.clear();
    }

    @Test
    void sixthOtpRequestInMinuteReturns429() throws Exception {
        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/v1/auth/otp")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"phone":"+251933000001","purpose":"login","deviceKey":"dev-rl"}
                                    """))
                    .andExpect(status().isAccepted());
        }
        mockMvc.perform(post("/v1/auth/otp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"+251933000001","purpose":"login","deviceKey":"dev-rl"}
                                """))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.error.code").value("RATE_LIMITED"));
    }

    @Test
    void unknownUserAndWrongPinAnswerIdenticallyAndFiveFailuresLockAccount() throws Exception {
        String phone = "+251933000111";
        UUID userId = registerUser(phone, "482913", "dev-lock");

        MvcResult unknown = mockMvc.perform(post("/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"+251999999999","pin":"111111","deviceKey":"dev-lock"}
                                """))
                .andExpect(status().isUnauthorized())
                .andReturn();
        MvcResult wrong = mockMvc.perform(post("/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"%s","pin":"111111","deviceKey":"dev-lock"}
                                """.formatted(phone)))
                .andExpect(status().isUnauthorized())
                .andReturn();

        var uErr = mapper.readTree(unknown.getResponse().getContentAsString()).path("error");
        var wErr = mapper.readTree(wrong.getResponse().getContentAsString()).path("error");
        assertThat(uErr.path("code").asString()).isEqualTo(wErr.path("code").asString());
        assertThat(uErr.path("message").asString()).isEqualTo(wErr.path("message").asString());

        // 3 more failures (total 5) trigger ACCOUNT_LOCKED + user.locked outbox event
        for (int i = 0; i < 3; i++) {
            mockMvc.perform(post("/v1/auth/token")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"phone":"%s","pin":"111111","deviceKey":"dev-lock"}
                                    """.formatted(phone)))
                    .andExpect(status().isUnauthorized());
        }
        mockMvc.perform(post("/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"%s","pin":"111111","deviceKey":"dev-lock"}
                                """.formatted(phone)))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.error.code").value("ACCOUNT_LOCKED"));

        // Even the right PIN is refused while locked
        mockMvc.perform(post("/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"%s","pin":"482913","deviceKey":"dev-lock"}
                                """.formatted(phone)))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.error.code").value("ACCOUNT_LOCKED"));

        Integer lockedEvents = jdbc.queryForObject(
                "SELECT COUNT(*) FROM outbox_event WHERE aggregate_id = ? AND event_type = 'user.locked'",
                Integer.class, userId);
        assertThat(lockedEvents).isEqualTo(1);
    }

    private UUID registerUser(String phone, String pin, String deviceKey) throws Exception {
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
        return UUID.fromString(mapper.readTree(reg.getResponse().getContentAsString()).path("userId").asString());
    }
}
