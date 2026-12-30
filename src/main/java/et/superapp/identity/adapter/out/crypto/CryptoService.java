package et.superapp.identity.adapter.out.crypto;

import et.superapp.identity.application.port.out.CryptoPort;
import et.superapp.identity.config.IdentityProperties;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.core.env.Environment;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class CryptoService implements CryptoPort {

    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final Set<String> EPHEMERAL_ALLOWED_PROFILES = Set.of("dev", "test");
    private static final Set<String> STRICT_ENVS = Set.of("prod", "production", "staging", "stage");

    private final SecretKeySpec aesKey;
    private final SecretKeySpec hmacKey;
    private final Pbkdf2PasswordEncoder secretEncoder =
            Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    private final SecureRandom secureRandom = new SecureRandom();

    public CryptoService(IdentityProperties properties, Environment environment) {
        String env = properties.environment() == null ? "" : properties.environment().trim().toLowerCase(Locale.ROOT);
        boolean allowEphemeral = Arrays.stream(environment.getActiveProfiles())
                .anyMatch(EPHEMERAL_ALLOWED_PROFILES::contains)
                && !STRICT_ENVS.contains(env);
        byte[] encBytes = resolveKey(
                properties.crypto().encryptionKeyBase64(), allowEphemeral, "IDENTITY_ENCRYPTION_KEY", 32);
        byte[] macBytes = resolveKey(
                properties.crypto().hashKeyBase64(), allowEphemeral, "IDENTITY_HASH_KEY", 32);
        this.aesKey = new SecretKeySpec(encBytes, "AES");
        this.hmacKey = new SecretKeySpec(macBytes, "HmacSHA256");
    }

    private byte[] resolveKey(String base64, boolean allowEphemeral, String name, int minBytes) {
        if (base64 != null && !base64.isBlank()) {
            byte[] decoded = Base64.getDecoder().decode(base64);
            if (decoded.length < minBytes) {
                throw new IllegalStateException(name + " must be at least " + minBytes + " bytes");
            }
            return decoded.length == minBytes ? decoded : Arrays.copyOf(decoded, minBytes);
        }
        if (!allowEphemeral) {
            throw new IllegalStateException(
                    name + " must be configured from OpenBao outside explicit 'dev'/'test' profiles");
        }
        byte[] ephemeral = new byte[minBytes];
        new SecureRandom().nextBytes(ephemeral);
        return ephemeral;
    }

    @Override
    public byte[] encrypt(String plaintext) {
        try {
            byte[] iv = new byte[GCM_IV_LENGTH];
            secureRandom.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            ByteBuffer buffer = ByteBuffer.allocate(iv.length + ct.length);
            buffer.put(iv);
            buffer.put(ct);
            return buffer.array();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Encryption failed", ex);
        }
    }

    @Override
    public String decrypt(byte[] ciphertext) {
        try {
            ByteBuffer buffer = ByteBuffer.wrap(ciphertext);
            byte[] iv = new byte[GCM_IV_LENGTH];
            buffer.get(iv);
            byte[] ct = new byte[buffer.remaining()];
            buffer.get(ct);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Decryption failed", ex);
        }
    }

    @Override
    public String keyedHash(String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(hmacKey);
            byte[] digest = mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC computation failed", ex);
        }
    }

    @Override
    public String hashSecret(String rawSecret) {
        return secretEncoder.encode(rawSecret);
    }

    @Override
    public boolean verifySecret(String rawSecret, String encodedHash) {
        if (rawSecret == null || encodedHash == null) {
            return false;
        }
        return secretEncoder.matches(rawSecret, encodedHash);
    }

    @Override
    public String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("SHA-256 failed", ex);
        }
    }

    @Override
    public String randomSixDigitCode() {
        return String.format("%06d", secureRandom.nextInt(1_000_000));
    }

    @Override
    public String randomOpaqueToken() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
