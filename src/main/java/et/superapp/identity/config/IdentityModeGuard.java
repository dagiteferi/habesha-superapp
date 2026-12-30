package et.superapp.identity.config;

import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

/**
 * Fails fast on startup if Keycloak is disabled or fake SMS is enabled outside an explicit
 * {@code dev} or {@code test} Spring profile, or whenever {@code identity.environment} is
 * production/staging.
 */
@Component
public class IdentityModeGuard implements InitializingBean {

    private static final Set<String> LOCAL_ALLOWED_PROFILES = Set.of("dev", "test");
    private static final Set<String> DISALLOWED_ENVS = Set.of("prod", "production", "staging", "stage");

    private final IdentityProperties properties;
    private final Environment environment;

    public IdentityModeGuard(IdentityProperties properties, Environment environment) {
        this.properties = properties;
        this.environment = environment;
    }

    @Override
    public void afterPropertiesSet() {
        String envName = properties.environment() == null
                ? ""
                : properties.environment().trim().toLowerCase(Locale.ROOT);
        boolean keycloakEnabled = properties.keycloak() != null && properties.keycloak().enabled();
        boolean fakeSms = properties.sms() != null
                && "fake".equalsIgnoreCase(properties.sms().mode());
        boolean hasLocalProfile = Arrays.stream(environment.getActiveProfiles())
                .anyMatch(LOCAL_ALLOWED_PROFILES::contains);

        if (!keycloakEnabled) {
            if (DISALLOWED_ENVS.contains(envName)) {
                throw new IllegalStateException(
                        "Refusing to start: identity.keycloak.enabled=false is forbidden in environment=" + envName);
            }
            if (!hasLocalProfile) {
                throw new IllegalStateException(
                        "Refusing to start: local identity provider requires an explicit 'dev' or 'test' Spring profile");
            }
        }

        if (fakeSms) {
            if (DISALLOWED_ENVS.contains(envName)) {
                throw new IllegalStateException(
                        "Refusing to start: identity.sms.mode=fake is forbidden in environment=" + envName);
            }
            if (!hasLocalProfile) {
                throw new IllegalStateException(
                        "Refusing to start: fake SMS sender requires an explicit 'dev' or 'test' Spring profile");
            }
        }
    }
}
