package com.github.jinahya.pqc;

import org.jspecify.annotations.Nullable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.params.provider.Arguments.argumentSet;

/**
 * Transports a secret (symmetric) key with RSA: the sender wraps the key with the receiver's public
 * key, and the receiver unwraps it with the private key.
 * <p>
 * The algorithms and sizes are what every implementation of the Java SE Platform must support. Each
 * case runs with the JDK's providers and with Bouncy Castle.
 *
 * @see <a
 * href="https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements">
 * Security Algorithm Implementation Requirements</a>
 */
class SymmetricKeyTest {

    // null means the JDK's providers, in preference order
    private static final List<Arguments> PROVIDERS = List.of(
            argumentSet("JDK", (Provider) null),
            argumentSet("BC", new BouncyCastleProvider())
    );

    // Cipher; with the key sizes of 1024 and 2048
    private static final List<String> RSA_TRANSFORMATIONS = List.of(
            "RSA/ECB/OAEPWithSHA-1AndMGF1Padding",
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
    );

    // KeyPairGenerator; RSA (1024, 2048, 3072, 4096)
    private static final List<Integer> RSA_KEY_SIZES = List.of(
            1024,
            2048,
            3072,
            4096
    );

    // KeyGenerator; AES (128, 256), ChaCha20, HmacSHA1, HmacSHA256
    // a key size of 0 means the provider's default
    private static final List<List<Object>> SECRET_KEYS = List.of(
            List.of("AES", 128),
            List.of("AES", 256),
            List.of("ChaCha20", 0),
            List.of("HmacSHA1", 0),
            List.of("HmacSHA256", 0)
    );

    static Stream<Arguments> getArgumentsStream() {
        return PROVIDERS.stream().flatMap(p -> RSA_TRANSFORMATIONS.stream().flatMap(
                t -> RSA_KEY_SIZES.stream().flatMap(s -> SECRET_KEYS.stream().map(k -> argumentSet(
                        String.format("%s, %s, %d, %s(%d)", ((Arguments.ArgumentSet) p).getName(),
                                      t, s, k.get(0), (Integer) k.get(1)),
                        p.get()[0], t, s, k.get(0), k.get(1)
                )))
        ));
    }

    @MethodSource("getArgumentsStream")
    @ParameterizedTest
    void RSA(final @Nullable Provider provider,
             final @Nullable String transformation,
             final int rsaKeySize,
             final @Nullable String secretKeyAlgorithm,
             final int secretKeySize)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // receiver: generates an RSA key pair; publishes the public key
        final var keyPairGenerator = provider == null
                                     ? KeyPairGenerator.getInstance("RSA")
                                     : KeyPairGenerator.getInstance("RSA", provider);
        keyPairGenerator.initialize(rsaKeySize);
        final var keyPair = keyPairGenerator.generateKeyPair();
        // sender: generates a secret key
        final var keyGenerator = provider == null
                                 ? KeyGenerator.getInstance(secretKeyAlgorithm)
                                 : KeyGenerator.getInstance(secretKeyAlgorithm, provider);
        if (secretKeySize > 0) {
            keyGenerator.init(secretKeySize);
        }
        final var secretKey = keyGenerator.generateKey();
        // sender: wraps the secret key with the receiver's public key
        final var cipher = provider == null
                           ? Cipher.getInstance(transformation)
                           : Cipher.getInstance(transformation, provider);
        cipher.init(Cipher.WRAP_MODE, keyPair.getPublic());
        // OAEP carries at most k - 2 * hLen - 2 bytes (RFC 8017, 7.1.1)
        final var hLen = transformation.contains("SHA-256") ? 32 : 20;
        final var maxLength = rsaKeySize / Byte.SIZE - 2 * hLen - 2;
        // ------------------------------------------------------------------------------------ when
        // a secret key longer than that cannot be wrapped
        if (secretKey.getEncoded().length > maxLength) {
            assertThrows(InvalidKeyException.class, () -> cipher.wrap(secretKey));
            return;
        }
        final var wrapped = cipher.wrap(secretKey);
        // receiver: unwraps the secret key with the private key
        cipher.init(Cipher.UNWRAP_MODE, keyPair.getPrivate());
        final var unwrapped =
                (SecretKey) cipher.unwrap(wrapped, secretKeyAlgorithm, Cipher.SECRET_KEY);
        // ------------------------------------------------------------------------------------ then
        assertEquals(rsaKeySize / Byte.SIZE, wrapped.length);
        assertArrayEquals(secretKey.getEncoded(), unwrapped.getEncoded());
    }
}
