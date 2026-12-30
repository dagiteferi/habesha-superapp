package et.superapp.identity.application.port.out;

import et.superapp.identity.domain.model.UserKind;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Issues and verifies short-lived Identity-owned JWTs (step-up, USSD, and local dev/test tokens). */
public interface TokenIssuerPort {

    String issueAccessToken(
            UUID userId,
            UUID partyId,
            UserKind kind,
            List<String> roles,
            List<String> permissions,
            UUID sessionId,
            int ttlSeconds);

    String issueStepUpToken(UUID userId, UUID sessionId, long amountSantim, String reference, int ttlSeconds);

    String issueUssdToken(UUID userId, UUID partyId, UUID sessionId, int ttlSeconds);

    String INTERNAL_KEY_ID = "identity-internal-hs256";

    VerifiedClaims verifyToken(String token);

    VerifiedClaims verifyStepUpToken(
            String token, UUID expectedUserId, long expectedAmountSantim, String expectedReference);

    record VerifiedClaims(
            String subject,
            String issuer,
            List<String> audience,
            String tokenType,
            UUID sessionId,
            UUID partyId,
            String kind,
            List<String> roles,
            List<String> permissions,
            Instant issuedAt,
            Instant expiresAt,
            Long amountSantim,
            String reference) {}
}
