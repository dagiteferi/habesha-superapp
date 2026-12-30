package et.superapp.identity.config;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import et.superapp.identity.adapter.out.crypto.LocalJwtTokenService;
import et.superapp.identity.domain.model.UserKind;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

class IdentityModeGuardTest {

    private IdentityProperties props(String env, boolean keycloakEnabled) {
        return new IdentityProperties(
                env, UUID.randomUUID(), 300, 300, 3, 5, 15, 900, 604800, 120, 180, 24,
                new IdentityProperties.RateLimit(5, 5),
                new IdentityProperties.Sms("fake", "http://localhost:8099", 1000, 1000),
                new IdentityProperties.Keycloak(
                        keycloakEnabled, "http://localhost:8180",
                        "superapp-customers", "superapp-staff",
                        "identity-service", "secret",
                        "identity-service-staff", "secret",
                        "master", "admin-cli", "", "",
                        1000, 1000),
                new IdentityProperties.Jwt(
                        "https://id.local/customers", "https://id.local/staff", "superapp-api", "", ""),
                new IdentityProperties.Crypto("", "", ""),
                new IdentityProperties.Outbox(false, 1000, 50));
    }

    @Test
    void refusesToStartWithLocalIdpWithoutDevOrTestProfile() {
        MockEnvironment env = new MockEnvironment();
        IdentityModeGuard guard = new IdentityModeGuard(props("dev", false), env);
        assertThatThrownBy(guard::afterPropertiesSet)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("dev")
                .hasMessageContaining("test");
    }

    @Test
    void refusesToStartWithLocalIdpInProdOrStagingEvenIfDevProfileIsSet() {
        for (String envName : List.of("prod", "production", "staging")) {
            MockEnvironment env = new MockEnvironment();
            env.setActiveProfiles("dev");
            IdentityModeGuard guard = new IdentityModeGuard(props(envName, false), env);
            assertThatThrownBy(guard::afterPropertiesSet)
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("forbidden");
        }
    }

    @Test
    void allowsLocalIdpOnlyInExplicitDevOrTestProfile() {
        for (String profile : List.of("dev", "test")) {
            MockEnvironment env = new MockEnvironment();
            env.setActiveProfiles(profile);
            assertThatCode(() -> new IdentityModeGuard(props("dev", false), env).afterPropertiesSet())
                    .doesNotThrowAnyException();
        }
    }

    @Test
    void allowsKeycloakByDefaultWithoutSpecialProfile() {
        MockEnvironment env = new MockEnvironment();
        assertThatCode(() -> new IdentityModeGuard(props("prod", true), env).afterPropertiesSet())
                .doesNotThrowAnyException();
    }

    @Test
    void refusesLocalLoginAccessTokenSigningOutsideDevOrTest() {
        MockEnvironment env = new MockEnvironment();
        IdentityProperties props = new IdentityProperties(
                "prod", UUID.randomUUID(), 300, 300, 3, 5, 15, 900, 604800, 120, 180, 24,
                new IdentityProperties.RateLimit(5, 5),
                new IdentityProperties.Sms("fake", "http://localhost:8099", 1000, 1000),
                null,
                new IdentityProperties.Jwt(
                        "https://id.local/customers", "https://id.local/staff", "superapp-api", "",
                        java.util.Base64.getEncoder().encodeToString(new byte[32])),
                new IdentityProperties.Crypto("", "", ""),
                new IdentityProperties.Outbox(false, 1000, 50));
        LocalJwtTokenService svc = new LocalJwtTokenService(props, env);
        assertThatThrownBy(() -> svc.issueAccessToken(
                UUID.randomUUID(), null, UserKind.customer,
                List.of("customer"), List.of(), UUID.randomUUID(), 900))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("forbidden");
    }
}
