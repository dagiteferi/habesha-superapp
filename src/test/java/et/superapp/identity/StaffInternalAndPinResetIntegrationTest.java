package et.superapp.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import et.superapp.identity.adapter.out.provider.sms.FakeSmsSenderAdapter;
import et.superapp.identity.adapter.out.ratelimit.InMemorySlidingWindowRateLimiter;
import et.superapp.identity.application.port.out.TokenIssuerPort;
import et.superapp.identity.domain.model.UserKind;
import java.sql.Timestamp;
import java.time.Instant;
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
class StaffInternalAndPinResetIntegrationTest {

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
    private TokenIssuerPort tokenIssuer;

    @Autowired
    private JdbcTemplate jdbc;

    private final JsonMapper mapper = JsonMapper.builder().build();

    @BeforeEach
    void reset() {
        fakeSms.clear();
        rateLimiter.clear();
    }

    @Test
    void internalEndpointsRequireServiceRoleAndWorkCorrectly() throws Exception {
        String phone = "+251955000111";
        JsonNode user = registerUser(phone, "482913", "dev-int");
        UUID userId = UUID.fromString(user.path("userId").asString());
        String customerToken = user.path("accessToken").asString();
        String serviceToken = tokenIssuer.issueAccessToken(
                UUID.randomUUID(), null, UserKind.staff,
                List.of("service"), List.of(), UUID.randomUUID(), 300);

        // Customer cannot call internal endpoints -> 403
        mockMvc.perform(post("/v1/users/lookup")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + customerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"phone\":\"%s\"}".formatted(phone)))
                .andExpect(status().isForbidden());

        // Service can lookup user, read contact, link party, find by party
        mockMvc.perform(post("/v1/users/lookup")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"phone\":\"%s\"}".formatted(phone)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(userId.toString()))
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

        // Linking a different party fails with 409
        mockMvc.perform(put("/v1/users/" + userId + "/party")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"partyRef\":\"%s\"}".formatted(UUID.randomUUID())))
                .andExpect(status().isConflict());

        mockMvc.perform(get("/v1/users/by-party/" + partyId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userIds[0].userId").value(userId.toString()));

        // USSD PIN verify returns short-lived token
        mockMvc.perform(post("/v1/users/pin/verify")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"phone\":\"%s\",\"pin\":\"482913\",\"channel\":\"ussd\"}".formatted(phone)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.expiresIn").value(180));

        // Disabling user revokes active session immediately
        mockMvc.perform(post("/v1/users/" + userId + "/status")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + serviceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"disabled\",\"reason\":\"Fraud alert\"}"))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + customerToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void staffEndpointsEnforcePermissionsAndBlockSelfApproval() throws Exception {
        UUID adminId = UUID.randomUUID();
        String adminToken = tokenIssuer.issueAccessToken(
                adminId, null, UserKind.staff,
                List.of("USER_ADMIN"), List.of("USER:CREATE", "USER:ASSIGN"), UUID.randomUUID(), 300);
        String customerToken = registerUser("+251955000222", "482913", "dev-c").path("accessToken").asString();

        // Customer forbidden from staff endpoints
        mockMvc.perform(post("/v1/staff/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + customerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"x@example.com\",\"roles\":[\"SUPPORT\"]}"))
                .andExpect(status().isForbidden());

        // Admin creates staff user
        MvcResult created = mockMvc.perform(post("/v1/staff/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"reviewer@example.com\",\"roles\":[\"REVIEWER\"]}"))
                .andExpect(status().isCreated())
                .andReturn();
        UUID staffId = UUID.fromString(
                mapper.readTree(created.getResponse().getContentAsString()).path("userId").asString());

        // Admin cannot change own roles -> 403 SELF_APPROVAL
        mockMvc.perform(put("/v1/staff/users/" + adminId + "/roles")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"roles\":[\"AUDITOR\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("SELF_APPROVAL"));

        // Admin can update another staff user's roles
        mockMvc.perform(put("/v1/staff/users/" + staffId + "/roles")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"roles\":[\"SUPPORT\",\"AUDITOR\"]}"))
                .andExpect(status().isNoContent());
    }

    @Test
    void pinResetRespectsRecoveryWaitingPeriodAndRevokesSessions() throws Exception {
        String phone = "+251955000333";
        JsonNode user = registerUser(phone, "482913", "dev-rst");
        UUID userId = UUID.fromString(user.path("userId").asString());
        String oldAccess = user.path("accessToken").asString();

        // Pending recovery whose waiting period is NOT over -> 409 WAITING_PERIOD
        UUID recoveryId = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO recovery_request (id, user_id, status, ready_at, reason)
                VALUES (?, ?, 'pending', ?, 'lost_phone')
                """, recoveryId, userId, Timestamp.from(Instant.now().plusSeconds(3600)));

        String otp1 = requestAndVerifyOtp(phone, "pin_reset", "dev-rst");
        mockMvc.perform(post("/v1/auth/pin/reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"otpToken\":\"%s\",\"newPin\":\"654321\",\"recoveryId\":\"%s\"}"
                                .formatted(otp1, recoveryId)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error.code").value("WAITING_PERIOD"));

        // Advance recovery ready_at into the past -> reset succeeds and revokes old session
        jdbc.update("UPDATE recovery_request SET ready_at = ? WHERE id = ?",
                Timestamp.from(Instant.now().minusSeconds(60)), recoveryId);

        String otp2 = requestAndVerifyOtp(phone, "pin_reset", "dev-rst");
        mockMvc.perform(post("/v1/auth/pin/reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"otpToken\":\"%s\",\"newPin\":\"654321\",\"recoveryId\":\"%s\"}"
                                .formatted(otp2, recoveryId)))
                .andExpect(status().isNoContent());

        // Old token revoked
        mockMvc.perform(get("/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + oldAccess))
                .andExpect(status().isUnauthorized());

        // Old PIN fails, new PIN succeeds
        mockMvc.perform(post("/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"phone\":\"%s\",\"pin\":\"482913\",\"deviceKey\":\"dev-rst\"}".formatted(phone)))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"phone\":\"%s\",\"pin\":\"654321\",\"deviceKey\":\"dev-rst\"}".formatted(phone)))
                .andExpect(status().isOk());
    }

    private JsonNode registerUser(String phone, String pin, String deviceKey) throws Exception {
        String otpToken = requestAndVerifyOtp(phone, "register", deviceKey);
        MvcResult reg = mockMvc.perform(post("/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"otpToken":"%s","pin":"%s","deviceKey":"%s","language":"am"}
                                """.formatted(otpToken, pin, deviceKey)))
                .andExpect(status().isCreated())
                .andReturn();
        return mapper.readTree(reg.getResponse().getContentAsString());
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
        Matcher m = CODE_PATTERN.matcher(fakeSms.messagesFor(phone).getLast().text());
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
