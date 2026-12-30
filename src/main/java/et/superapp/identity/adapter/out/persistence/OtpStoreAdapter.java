package et.superapp.identity.adapter.out.persistence;

import et.superapp.identity.application.port.out.OtpStorePort;
import et.superapp.identity.domain.model.OtpChallenge;
import et.superapp.identity.domain.model.OtpPurpose;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Component;

@Component
public class OtpStoreAdapter implements OtpStorePort {

    private final JpaOtpChallengeRepository challenges;
    private final JpaOtpTokenRepository tokens;

    public OtpStoreAdapter(JpaOtpChallengeRepository challenges, JpaOtpTokenRepository tokens) {
        this.challenges = challenges;
        this.tokens = tokens;
    }

    @Override
    public void saveChallenge(OtpChallenge challenge) {
        Instant now = Instant.now();
        OtpChallengeEntity entity = challenges.findById(challenge.id())
                .map(existing -> {
                    existing.setAttempts(challenge.attempts());
                    existing.setUsedAt(challenge.usedAt());
                    existing.setUpdatedAt(now);
                    return existing;
                })
                .orElseGet(() -> new OtpChallengeEntity(
                        challenge.id(), challenge.phoneHash(), challenge.phoneEnc(),
                        challenge.purpose().name(), challenge.deviceKey(), challenge.codeHash(),
                        challenge.attempts(), challenge.expiresAt(), challenge.usedAt(), now));
        challenges.saveAndFlush(entity);
    }

    @Override
    public Optional<OtpChallenge> findChallengeForUpdate(UUID challengeId) {
        return challenges.findByIdForUpdate(challengeId)
                .map(e -> new OtpChallenge(
                        e.getId(), e.getPhoneHash(), e.getPhoneEnc(),
                        OtpPurpose.valueOf(e.getPurpose()),
                        e.getDeviceKey(), e.getCodeHash(), e.getAttempts(),
                        e.getExpiresAt(), e.getUsedAt()));
    }

    @Override
    public void saveOtpToken(
            String tokenHash, UUID challengeId, String phoneHash, byte[] phoneEnc,
            OtpPurpose purpose, String deviceKey, Instant expiresAt) {
        tokens.saveAndFlush(new OtpTokenEntity(
                tokenHash, challengeId, phoneHash, phoneEnc,
                purpose.name(), deviceKey, expiresAt, Instant.now()));
    }

    @Override
    public Optional<OtpTokenRecord> findOtpTokenForUpdate(String tokenHash) {
        return tokens.findByTokenHashForUpdate(tokenHash)
                .map(e -> new OtpTokenRecord(
                        e.getTokenHash(), e.getChallengeId(), e.getPhoneHash(), e.getPhoneEnc(),
                        OtpPurpose.valueOf(e.getPurpose()), e.getDeviceKey(),
                        e.getExpiresAt(), e.getUsedAt()));
    }

    @Override
    public void markOtpTokenUsed(String tokenHash, Instant usedAt) {
        tokens.findById(tokenHash).ifPresent(e -> {
            e.setUsedAt(usedAt);
            e.setUpdatedAt(usedAt);
            tokens.save(e);
        });
    }
}
