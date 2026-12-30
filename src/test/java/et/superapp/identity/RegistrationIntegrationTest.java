package et.superapp.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import et.superapp.identity.adapter.out.provider.sms.FakeSmsSenderAdapter;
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
class RegistrationIntegrationTest {

    private static final Pattern CODE_PATTERN = Pattern.compile("(\\d{6})");

    @Container
    @ServiceConnection
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private FakeSmsSenderAdapter fakeSms;

    @Autowired
    private JdbcTemplate jdbc;

    private final JsonMapper mapper = JsonMapper.builder().build();

    @BeforeEach
    void reset() {
        fakeSms.clear();
    }

    @Test
    void registersUserStoresEncryptedPhoneWritesOutboxAndRejectsDuplicatePhone() throws Exception {
        String phone = "+251911223344";
        String otpToken = requestAndVerifyOtp(phone, "register", "device-A");

        MvcResult reg = mockMvc.perform(post("/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"otpToken":"%s","pin":"482913","deviceKey":"device-A","language":"am"}
                                """.formatted(otpToken)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.userId").isNotEmpty())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andExpect(jsonPath("$.expiresIn").value(900))
                .andReturn();

        UUID userId = UUID.fromString(
                mapper.readTree(reg.getResponse().getContentAsString()).path("userId").asString());

        // Phone is encrypted at rest and never stored as plaintext bytes
        byte[] phoneEnc = jdbc.queryForObject(
                "SELECT phone_enc FROM user_account WHERE user_id = ?", byte[].class, userId);
        assertThat(phoneEnc).isNotNull();
        assertThat(new String(phoneEnc)).doesNotContain(phone);

        // Outbox contains user.registered and device.changed events without PII
        Integer registeredEvents = jdbc.queryForObject(
                "SELECT COUNT(*) FROM outbox_event WHERE aggregate_id = ? AND event_type = 'user.registered'",
                Integer.class, userId);
        Integer deviceEvents = jdbc.queryForObject(
                "SELECT COUNT(*) FROM outbox_event WHERE aggregate_id = ? AND event_type = 'device.changed'",
                Integer.class, userId);
        assertThat(registeredEvents).isEqualTo(1);
        assertThat(deviceEvents).isEqualTo(1);

        // Audit record exists
        Integer auditCount = jdbc.queryForObject(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'USER_REGISTER' AND target = ? AND result = 'SUCCESS'",
                Integer.class, userId.toString());
        assertThat(auditCount).isEqualTo(1);

        // Reusing the same otpToken is rejected
        mockMvc.perform(post("/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"otpToken":"%s","pin":"482913","deviceKey":"device-A","language":"am"}
                                """.formatted(otpToken)))
                .andExpect(status().isUnauthorized());

        // Duplicate phone with a fresh OTP returns 409 PHONE_IN_USE
        String secondOtpToken = requestAndVerifyOtp(phone, "register", "device-B");
        mockMvc.perform(post("/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"otpToken":"%s","pin":"482913","deviceKey":"device-B","language":"en"}
                                """.formatted(secondOtpToken)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error.code").value("PHONE_IN_USE"));
    }

    @Test
    void rejectsOtpTokenFromWrongPurposeOrDevice() throws Exception {
        String loginToken = requestAndVerifyOtp("+251911556677", "login", "device-X");
        mockMvc.perform(post("/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"otpToken":"%s","pin":"482913","deviceKey":"device-X","language":"en"}
                                """.formatted(loginToken)))
                .andExpect(status().isUnauthorized());

        String wrongDeviceToken = requestAndVerifyOtp("+251911556688", "register", "device-1");
        mockMvc.perform(post("/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"otpToken":"%s","pin":"482913","deviceKey":"device-2","language":"en"}
                                """.formatted(wrongDeviceToken)))
                .andExpect(status().isUnauthorized());
    }

    private String requestAndVerifyOtp(String phone, String purpose, String deviceKey) throws Exception {
        MvcResult sent = mockMvc.perform(post("/v1/auth/otp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"%s","purpose":"%s","deviceKey":"%s"}
                                """.formatted(phone, purpose, deviceKey)))
                .andExpect(status().isAccepted())
                .andReturn();
        String challengeId = mapper.readTree(sent.getResponse().getContentAsString())
                .path("challengeId").asString();
        String text = fakeSms.messagesFor(phone).getLast().text();
        Matcher m = CODE_PATTERN.matcher(text);
        assertThat(m.find()).isTrue();

        MvcResult verified = mockMvc.perform(post("/v1/auth/otp/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"challengeId":"%s","code":"%s"}
                                """.formatted(challengeId, m.group(1))))
                .andExpect(status().isOk())
                .andReturn();
        return mapper.readTree(verified.getResponse().getContentAsString()).path("otpToken").asString();
    }
}
