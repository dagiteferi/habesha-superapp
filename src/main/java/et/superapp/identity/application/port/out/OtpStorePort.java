package et.superapp.identity.application.port.out;

import et.superapp.identity.domain.model.OtpChallenge;
import et.superapp.identity.domain.model.OtpPurpose;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface OtpStorePort {
    void saveChallenge(OtpChallenge challenge);
    Optional<OtpChallenge> findChallengeForUpdate(UUID challengeId);
    void saveOtpToken(
            String tokenHash, UUID challengeId, String phoneHash, byte[] phoneEnc,
            OtpPurpose purpose, String deviceKey, Instant expiresAt);
    Optional<OtpTokenRecord> findOtpTokenForUpdate(String tokenHash);
    void markOtpTokenUsed(String tokenHash, Instant usedAt);

    record OtpTokenRecord(
            String tokenHash,
            UUID challengeId,
            String phoneHash,
            byte[] phoneEnc,
            OtpPurpose purpose,
            String deviceKey,
            Instant expiresAt,
            Instant usedAt) {}
}
