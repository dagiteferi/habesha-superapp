package et.superapp.identity.config;

import java.util.UUID;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "identity")
public record IdentityProperties(
        String environment,
        UUID tenantId,
        int otpTtlSeconds,
        int otpTokenTtlSeconds,
        int otpMaxAttempts,
        int lockThreshold,
        int lockDurationMinutes,
        int accessTtlSeconds,
        int refreshTtlSeconds,
        int stepUpTtlSeconds,
        int ussdTtlSeconds,
        int recoveryWaitingHours,
        RateLimit rateLimit,
        Sms sms,
        Keycloak keycloak,
        Jwt jwt,
        Crypto crypto,
        Outbox outbox) {

    public record RateLimit(int otpPerMinute, int loginPerMinute) {}

    public record Sms(String mode, String providerUrl, int connectTimeoutMs, int readTimeoutMs) {}

    public record Keycloak(
            boolean enabled,
            String baseUrl,
            String customerRealm,
            String staffRealm,
            String customerClientId,
            String customerClientSecret,
            String staffClientId,
            String staffClientSecret,
            String adminRealm,
            String adminClientId,
            String adminUsername,
            String adminPassword,
            int connectTimeoutMs,
            int readTimeoutMs) {}

    public record Jwt(
            String issuer,
            String staffIssuer,
            String audience,
            String jwksUrl,
            String localSigningSecret) {}

    public record Crypto(
            String encryptionKeyBase64,
            String hashKeyBase64,
            String eventSigningKeyBase64) {}

    public record Outbox(boolean enabled, long pollIntervalMs, int batchSize) {}
}
