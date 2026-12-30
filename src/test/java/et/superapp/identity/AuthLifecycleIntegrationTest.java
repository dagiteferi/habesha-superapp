package et.superapp.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import et.superapp.identity.adapter.out.provider.sms.FakeSmsSenderAdapter;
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
class AuthLifecycleIntegrationTest {

    private static final Pattern CODE_PATTERN = Pattern.compile("(\\d{6})");

    @Container
    @ServiceConnection
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private FakeSmsSenderAdapter fakeSms;

    private final JsonMapper mapper = JsonMapper.builder().build();

    @BeforeEach
    void reset() {
        fakeSms.clear();
    }

    @Test
    void loginRefreshReuseRevokesSessionAndLogoutRevokesAccess() throws Exception {
        String phone = "+251922000111";
        registerUser(phone, "482913", "dev-main");

        // Login with trusted device succeeds
        JsonNode login = login(phone, "482913", "dev-main");
        String refresh1 = login.path("refreshToken").asString();
        assertThat(login.path("accessToken").asString()).isNotBlank();

        // Untrusted device gets 403 DEVICE_NOT_TRUSTED
        mockMvc.perform(post("/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"%s","pin":"482913","deviceKey":"dev-unknown"}
                                """.formatted(phone)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("DEVICE_NOT_TRUSTED"));

        // Refresh rotates token pair
        MvcResult refRes = mockMvc.perform(post("/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(refresh1)))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode rotated = mapper.readTree(refRes.getResponse().getContentAsString());
        String access2 = rotated.path("accessToken").asString();
        String refresh2 = rotated.path("refreshToken").asString();
        assertThat(refresh2).isNotEqualTo(refresh1);

        // Replaying old refresh1 MUST fail AND revoke refresh2 (entire family)
        mockMvc.perform(post("/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(refresh1)))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(refresh2)))
                .andExpect(status().isUnauthorized());

        // Revoked access2 token is rejected on logout
        mockMvc.perform(post("/v1/auth/logout")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + access2))
                .andExpect(status().isUnauthorized());

        // Fresh login then explicit logout succeeds, then token reuse fails
        JsonNode login2 = login(phone, "482913", "dev-main");
        String access3 = login2.path("accessToken").asString();
        mockMvc.perform(post("/v1/auth/logout")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + access3))
                .andExpect(status().isNoContent());

        mockMvc.perform(post("/v1/auth/logout")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + access3))
                .andExpect(status().isUnauthorized());
    }

    private void registerUser(String phone, String pin, String deviceKey) throws Exception {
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
        mockMvc.perform(post("/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"otpToken":"%s","pin":"%s","deviceKey":"%s","language":"am"}
                                """.formatted(otpToken, pin, deviceKey)))
                .andExpect(status().isCreated());
    }

    private JsonNode login(String phone, String pin, String deviceKey) throws Exception {
        MvcResult res = mockMvc.perform(post("/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"phone":"%s","pin":"%s","deviceKey":"%s"}
                                """.formatted(phone, pin, deviceKey)))
                .andExpect(status().isOk())
                .andReturn();
        return mapper.readTree(res.getResponse().getContentAsString());
    }
}
