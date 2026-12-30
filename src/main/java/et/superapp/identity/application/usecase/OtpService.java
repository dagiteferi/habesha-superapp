package et.superapp.identity.application.usecase;

import et.superapp.identity.application.port.out.CryptoPort;
import et.superapp.identity.application.port.out.OtpStorePort;
import et.superapp.identity.application.port.out.RateLimiterPort;
import et.superapp.identity.application.port.out.SmsSenderPort;
import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import et.superapp.identity.domain.model.OtpChallenge;
import et.superapp.identity.domain.model.OtpPurpose;
import et.superapp.identity.domain.model.vo.DeviceKey;
import et.superapp.identity.domain.model.vo.OtpCode;
import et.superapp.identity.domain.model.vo.PhoneNumber;
import java.time.Instant;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class OtpService {

    private final OtpStorePort otpStore;
    private final SmsSenderPort smsSender;
    private final CryptoPort crypto;
    private final RateLimiterPort rateLimiter;
    private final int otpTtlSeconds;
    private final int otpTokenTtlSeconds;
    private final int maxAttempts;
    private final int otpPerMinute;

    public OtpService(
            OtpStorePort otpStore,
            SmsSenderPort smsSender,
            CryptoPort crypto,
            RateLimiterPort rateLimiter,
            @Value("${identity.otp-ttl-seconds:300}") int otpTtlSeconds,
            @Value("${identity.otp-token-ttl-seconds:300}") int otpTokenTtlSeconds,
            @Value("${identity.otp-max-attempts:3}") int maxAttempts,
            @Value("${identity.rate-limit.otp-per-minute:5}") int otpPerMinute) {
        this.otpStore = otpStore;
        this.smsSender = smsSender;
        this.crypto = crypto;
        this.rateLimiter = rateLimiter;
        this.otpTtlSeconds = otpTtlSeconds;
        this.otpTokenTtlSeconds = otpTokenTtlSeconds;
        this.maxAttempts = maxAttempts;
        this.otpPerMinute = otpPerMinute;
    }

    public OtpAccepted requestOtp(PhoneNumber phone, OtpPurpose purpose, DeviceKey deviceKey) {
        UUID challengeId = UUID.randomUUID();
        String code = crypto.randomSixDigitCode();
        String phoneHash = crypto.keyedHash(phone.value());
        String bucket = "otp:" + phoneHash + ":" + crypto.sha256Hex(deviceKey.value());
        if (!rateLimiter.tryAcquire(bucket, otpPerMinute, 60)) {
            throw new IdentityException(ErrorCode.RATE_LIMITED);
        }
        byte[] phoneEnc = crypto.encrypt(phone.value());
        String codeHash = crypto.hashSecret(code);
        Instant expiresAt = Instant.now().plusSeconds(otpTtlSeconds);

        // Send SMS outside any DB transaction so slow/failed provider calls never hold locks.
        SmsSenderPort.SmsDeliveryResult result = smsSender.send(
                phone.value(),
                "Your code is " + code,
                SmsSenderPort.newClientRef(challengeId));
        if (!result.accepted()) {
            throw new IdentityException(ErrorCode.DEPENDENCY_UNAVAILABLE, "SMS delivery failed");
        }

        OtpChallenge challenge = OtpChallenge.create(
                challengeId, phoneHash, phoneEnc, purpose, deviceKey.value(), codeHash, expiresAt);
        otpStore.saveChallenge(challenge);
        return new OtpAccepted(challengeId, otpTtlSeconds);
    }

    @Transactional(noRollbackFor = IdentityException.class)
    public OtpVerified verifyOtp(UUID challengeId, OtpCode code) {
        Instant now = Instant.now();
        OtpChallenge challenge = otpStore.findChallengeForUpdate(challengeId)
                .orElseThrow(() -> new IdentityException(ErrorCode.CODE_INVALID));

        challenge.assertUsable(now, maxAttempts);

        if (!crypto.verifySecret(code.value(), challenge.codeHash())) {
            challenge.recordFailedAttempt(maxAttempts);
            otpStore.saveChallenge(challenge);
            throw new IdentityException(ErrorCode.CODE_INVALID);
        }

        challenge.markUsed(now);
        otpStore.saveChallenge(challenge);

        String rawToken = crypto.randomOpaqueToken();
        String tokenHash = crypto.sha256Hex(rawToken);
        otpStore.saveOtpToken(
                tokenHash, challenge.id(), challenge.phoneHash(), challenge.phoneEnc(),
                challenge.purpose(), challenge.deviceKey(), now.plusSeconds(otpTokenTtlSeconds));
        return new OtpVerified(rawToken, otpTokenTtlSeconds);
    }

    /** Validates and consumes a single-use OTP token for the expected purpose and device. */
    @Transactional(noRollbackFor = IdentityException.class)
    public OtpStorePort.OtpTokenRecord consumeOtpToken(String rawOtpToken, OtpPurpose expectedPurpose, String deviceKey) {
        if (rawOtpToken == null || rawOtpToken.isBlank()) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        String tokenHash = crypto.sha256Hex(rawOtpToken);
        Instant now = Instant.now();
        OtpStorePort.OtpTokenRecord record = otpStore.findOtpTokenForUpdate(tokenHash)
                .orElseThrow(() -> new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED));
        if (record.usedAt() != null || !now.isBefore(record.expiresAt())) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        if (record.purpose() != expectedPurpose) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        if (deviceKey != null && record.deviceKey() != null && !record.deviceKey().equals(deviceKey)) {
            throw new IdentityException(ErrorCode.AUTHENTICATION_REQUIRED);
        }
        otpStore.markOtpTokenUsed(tokenHash, now);
        return record;
    }

    /** Verifies a 6-digit SMS code sent for a specific phone hash (used by step-up or device trust). */
    @Transactional(noRollbackFor = IdentityException.class)
    public boolean verifyActiveCodeForPhone(String phoneHash, OtpPurpose purpose, OtpCode code) {
        throw new UnsupportedOperationException("Use verifyOtp(challengeId, code) with challenge ID");
    }

    public record OtpAccepted(UUID challengeId, int expiresInSeconds) {}
    public record OtpVerified(String otpToken, int expiresInSeconds) {}
}
