package com.github.jinahya.javax_.crypto;

import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class CipherTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#cipher-algorithms
    static final List<String> ALGORITHMS = List.of(
            "AES",
            "AESWrap",
            "AESWrapPad",
            "ARCFOUR",
            "Blowfish",
            "ChaCha20",
            "ChaCha20-Poly1305",
            "DES",
            "DESede",
            "DESedeWrap",
            "ECIES",
            "HPKE",
            // PBEWith<digest>And<encryption> / PBEWith<prf>And<encryption>; the document's examples
            "PBEWithMD5AndDES",
            "PBEWithHmacSHA256AndAES_128",
            "RC2",
            "RC4",
            "RC5",
            "RSA"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#cipher-algorithm-modes
    static final List<String> MODES = List.of(
            "NONE",
            "CBC",
            "CCM",
            "CFB",
            // CFB, CFBx; the document's example
            "CFB8",
            "CTR",
            "CTS",
            "ECB",
            "GCM",
            "KW",
            "KWP",
            "OFB",
            // OFB, OFBx; the document's example
            "OFB8",
            "PCBC"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#cipher-algorithm-paddings
    static final List<String> PADDINGS = List.of(
            "NoPadding",
            "ISO10126Padding",
            "OAEPPadding",
            // OAEPPadding / OAEPWith<digest>And<mgf>Padding; the document's examples
            "OAEPWithMD5AndMGF1Padding",
            "OAEPWithSHA-512AndMGF1Padding",
            "PKCS1Padding",
            "PKCS5Padding",
            "SSL3Padding"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_TRANSFORMATIONS = List.of(
            "AES/CBC/NoPadding", // 128
            "AES/CBC/PKCS5Padding", // 128
            "AES/ECB/NoPadding", // 128
            "AES/ECB/PKCS5Padding", // 128
            "AES/GCM/NoPadding", // 128, 256
            "ChaCha20-Poly1305",
            "PBEWithHmacSHA256AndAES_128",
            "PBEWithHmacSHA256AndAES_256",
            "RSA/ECB/OAEPWithSHA-1AndMGF1Padding", // 1024, 2048
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding" // 1024, 2048
    );

    // ---------------------------------------------------------------------------------------------

    /**
     * RSA key transport, which ML-KEM (FIPS 203) replaces. The sender wraps a secret key with the
     * receiver's RSA public key, and the receiver unwraps it with the private key. Shor's algorithm
     * breaks RSA.
     * <p>
     * The JDK splits RSA across two providers: SunRsaSign generates the key pair, and SunJCE does
     * the encryption.
     */
    @CsvSource({
            "SunRsaSign, SunJCE, 2048",
            "SunRsaSign, SunJCE, 3072",
            "SunRsaSign, SunJCE, 4096",
            "BC,         BC,     2048",
            "BC,         BC,     3072",
            "BC,         BC,     4096"
    })
    @DisplayName("RSA-OAEP key transport, replaced by ML-KEM")
    @ParameterizedTest
    void RSA_OAEP(final @Nullable String keyPairProvider,
                  final @Nullable String cipherProvider,
                  final int keySize)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var transformation = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
        // receiver: generates an RSA key pair; publishes the public key
        final var keyPairGenerator = KeyPairGenerator.getInstance("RSA", keyPairProvider);
        keyPairGenerator.initialize(keySize);
        final var receiverKeyPair = keyPairGenerator.generateKeyPair();
        // sender: generates an AES-256 key
        final var keyGenerator = KeyGenerator.getInstance("AES", cipherProvider);
        keyGenerator.init(256);
        final var secretKey = keyGenerator.generateKey();
        // ------------------------------------------------------------------------------------ when
        // sender: wraps the secret key with the receiver's public key
        final var wrapCipher = Cipher.getInstance(transformation, cipherProvider);
        wrapCipher.init(Cipher.WRAP_MODE, receiverKeyPair.getPublic());
        final var wrapped = wrapCipher.wrap(secretKey);
        // receiver: unwraps the secret key with the private key
        final var unwrapCipher = Cipher.getInstance(transformation, cipherProvider);
        unwrapCipher.init(Cipher.UNWRAP_MODE, receiverKeyPair.getPrivate());
        final var unwrapped = unwrapCipher.unwrap(wrapped, "AES", Cipher.SECRET_KEY);
        // ------------------------------------------------------------------------------------ then
        // the wrapped key is as long as the RSA modulus
        assertEquals(keySize / Byte.SIZE, wrapped.length);
        assertArrayEquals(secretKey.getEncoded(), unwrapped.getEncoded());
    }
}
