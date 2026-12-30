package et.superapp.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import et.superapp.identity.adapter.out.provider.sms.FakeSmsSenderAdapter;
import java.time.Instant;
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
        "spring.kafka.bootstrap-servers=localhost:19092"
})
@AutoConfigureMockMvc
@Testcontainers
class OtpIntegrationTest {

    private static final Pattern CODE_PATTERN = Pattern.compile("(\\d{6})");

    @Container
    @ServiceConnection
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private FakeSmsSenderAdapter fakeSms;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private final JsonMapper mapper = JsonMapper.builder().build();

    @BeforeEach
    void reset() {
        fakeSms.clear();
    }

    @Test
    void requestAndVerifyOtpWorksAndRejectsReuse() throws Exception {
        String phone = "+251911000001";
        MvcResult sent = mockMvc.perform(post("/v1/auth/otp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"%s","purpose":"register","deviceKey":"dev-1"}
                                """.formatted(phone)))
                .andExpect(status().isAccepted())
                .andExpect(header().exists("X-Request-Id"))
                .andExpect(jsonPath("$.challengeId").isNotEmpty())
                .andExpect(jsonPath("$.expiresInSeconds").value(300))
                .andReturn();

        String challengeId = mapper.readTree(sent.getResponse().getContentAsString())
                .path("challengeId").asString();

        // Code is stored only as a slow salted hash, never plaintext
        String storedHash = jdbcTemplate.queryForObject(
                "SELECT code_hash FROM otp_challenge WHERE id = ?", String.class, UUID.fromString(challengeId));
        String code = extractCode(phone);
        assertThat(storedHash).isNotEqualTo(code).isNotBlank();

        // Verify succeeds once
        mockMvc.perform(post("/v1/auth/otp/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"challengeId":"%s","code":"%s"}
                                """.formatted(challengeId, code)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.otpToken").isNotEmpty())
                .andExpect(jsonPath("$.expiresInSeconds").value(300));

        // Reusing the same challenge fails
        mockMvc.perform(post("/v1/auth/otp/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"challengeId":"%s","code":"%s"}
                                """.formatted(challengeId, code)))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error.code").value("CODE_INVALID"));
    }

    @Test
    void threeWrongAttemptsLockChallengeAndExpiredCodeFails() throws Exception {
        String phone = "+251911000011";
        MvcResult sent = mockMvc.perform(post("/v1/auth/otp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"%s","purpose":"login","deviceKey":"dev-1"}
                                """.formatted(phone)))
                .andExpect(status().isAccepted())
                .andReturn();
        String challengeId = mapper.readTree(sent.getResponse().getContentAsString())
                .path("challengeId").asString();
        String code = extractCode(phone);
        String wrong = code.equals("000000") ? "111111" : "000000";

        for (int i = 0; i < 3; i++) {
            mockMvc.perform(post("/v1/auth/otp/verify")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"challengeId":"%s","code":"%s"}
                                    """.formatted(challengeId, wrong)))
                    .andExpect(status().isUnprocessableEntity())
                    .andExpect(jsonPath("$.error.code").value("CODE_INVALID"));
        }

        // Even the right code fails after 3 wrong tries
        mockMvc.perform(post("/v1/auth/otp/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"challengeId":"%s","code":"%s"}
                                """.formatted(challengeId, code)))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.error.code").value("CODE_INVALID"));

        // Expired code returns CODE_EXPIRED
        MvcResult sent2 = mockMvc.perform(post("/v1/auth/otp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"+251911000021","purpose":"login","deviceKey":"dev-1"}
                                """))
                .andExpect(status().isAccepted())
                .andReturn();
        String id2 = mapper.readTree(sent2.getResponse().getContentAsString()).path("challengeId").asString();
        jdbcTemplate.update(
                "UPDATE otp_challenge SET expires_at = ? WHERE id = ?",
                java.sql.Timestamp.from(Instant.now().minusSeconds(10)), UUID.fromString(id2));
        mockMvc.perform(post("/v1/auth/otp/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"challengeId":"%s","code":"%s"}
                                """.formatted(id2, extractCode("+251911000021"))))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.error.code").value("CODE_EXPIRED"));
    }

    @Test
    void providerFailureReturns503NeverAccepted() throws Exception {
        mockMvc.perform(post("/v1/auth/otp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"+251911000002","purpose":"register","deviceKey":"dev-1"}
                                """))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error.code").value("DEPENDENCY_UNAVAILABLE"));
    }

    private String extractCode(String phone) {
        String text = fakeSms.messagesFor(phone).getLast().text();
        Matcher matcher = CODE_PATTERN.matcher(text);
        assertThat(matcher.find()).isTrue();
        return matcher.group(1);
    }
}
