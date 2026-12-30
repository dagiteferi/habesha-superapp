package et.superapp.identity.application.port.out;

/** Encryption, keyed hashing, slow salted secret hashing, and opaque token hashing. */
public interface CryptoPort {
    byte[] encrypt(String plaintext);
    String decrypt(byte[] ciphertext);
    String keyedHash(String value);
    String hashSecret(String rawSecret);
    boolean verifySecret(String rawSecret, String encodedHash);
    String sha256Hex(String value);
    String randomSixDigitCode();
    String randomOpaqueToken();
}
