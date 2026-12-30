package et.superapp.identity.config;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import et.superapp.identity.adapter.out.crypto.CryptoService;
import et.superapp.identity.adapter.out.crypto.LocalJwtTokenService;
import et.superapp.identity.domain.model.UserKind;
import java.util.Base64;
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
                        1000, 1000),
                new IdentityProperties.Jwt(
                        "https://id.local/customers", "https://id.local/staff", "superapp-api", "", "", ""),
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
        IdentityProperties kcHttp = new IdentityProperties(
                "prod", UUID.randomUUID(), 300, 300, 3, 5, 15, 900, 604800, 120, 180, 24,
                new IdentityProperties.RateLimit(5, 5),
                new IdentityProperties.Sms("http", "http://sms.internal", 1000, 1000),
                new IdentityProperties.Keycloak(
                        true, "http://keycloak:8080",
                        "superapp-customers", "superapp-staff",
                        "identity-service", "secret",
                        "identity-service-staff", "secret",
                        1000, 1000),
                new IdentityProperties.Jwt(
                        "https://id.local/customers", "https://id.local/staff", "superapp-api", "", "", ""),
                new IdentityProperties.Crypto("", "", ""),
                new IdentityProperties.Outbox(false, 1000, 50));
        assertThatCode(() -> new IdentityModeGuard(kcHttp, env).afterPropertiesSet())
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
                        "https://id.local/customers", "https://id.local/staff", "superapp-api", "", "",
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

    @Test
    void requiresEncryptionHashAndSigningKeysOutsideDevAndTest() {
        MockEnvironment noProfile = new MockEnvironment();
        assertThatThrownBy(() -> new CryptoService(props("dev", true), noProfile))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("IDENTITY_ENCRYPTION_KEY");

        MockEnvironment devProfile = new MockEnvironment();
        devProfile.setActiveProfiles("dev");
        assertThatThrownBy(() -> new CryptoService(props("staging", true), devProfile))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("IDENTITY_ENCRYPTION_KEY");

        assertThatThrownBy(() -> new CryptoService(props("prod", true), devProfile))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("IDENTITY_ENCRYPTION_KEY");

        // With explicit 32-byte keys, staging starts cleanly
        String key32 = Base64.getEncoder().encodeToString(new byte[32]);
        IdentityProperties configured = new IdentityProperties(
                "staging", UUID.randomUUID(), 300, 300, 3, 5, 15, 900, 604800, 120, 180, 24,
                new IdentityProperties.RateLimit(5, 5),
                new IdentityProperties.Sms("http", "http://localhost:8099", 1000, 1000),
                null,
                new IdentityProperties.Jwt(
                        "https://id.local/customers", "https://id.local/staff", "superapp-api", "", "", key32),
                new IdentityProperties.Crypto(key32, key32, key32),
                new IdentityProperties.Outbox(false, 1000, 50));
        assertThatCode(() -> new CryptoService(configured, noProfile)).doesNotThrowAnyException();

        // Missing JWT_LOCAL_SIGNING_SECRET fails fast outside dev/test and in staging
        assertThatThrownBy(() -> new LocalJwtTokenService(props("staging", true), devProfile))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("JWT_LOCAL_SIGNING_SECRET");
        assertThatThrownBy(() -> new LocalJwtTokenService(props("dev", true), noProfile))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("JWT_LOCAL_SIGNING_SECRET");
    }

    @Test
    void refusesFakeSmsOutsideDevAndTestAndInProdOrStaging() {
        MockEnvironment noProfile = new MockEnvironment();
        assertThatThrownBy(() -> new IdentityModeGuard(props("dev", true), noProfile).afterPropertiesSet())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("fake SMS");

        MockEnvironment devProfile = new MockEnvironment();
        devProfile.setActiveProfiles("dev");
        for (String envName : List.of("prod", "production", "staging")) {
            assertThatThrownBy(() -> new IdentityModeGuard(props(envName, true), devProfile).afterPropertiesSet())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("fake");
        }

        // HTTP SMS mode is allowed in prod without dev/test profile
        IdentityProperties httpProd = new IdentityProperties(
                "prod", UUID.randomUUID(), 300, 300, 3, 5, 15, 900, 604800, 120, 180, 24,
                new IdentityProperties.RateLimit(5, 5),
                new IdentityProperties.Sms("http", "http://sms.internal", 1000, 1000),
                new IdentityProperties.Keycloak(
                        true, "http://keycloak:8080",
                        "superapp-customers", "superapp-staff",
                        "identity-service", "s", "identity-service-staff", "s", 1000, 1000),
                new IdentityProperties.Jwt("https://a", "https://b", "superapp-api", "", "", ""),
                new IdentityProperties.Crypto("", "", ""),
                new IdentityProperties.Outbox(false, 1000, 50));
        assertThatCode(() -> new IdentityModeGuard(httpProd, noProfile).afterPropertiesSet())
                .doesNotThrowAnyException();
    }
}
