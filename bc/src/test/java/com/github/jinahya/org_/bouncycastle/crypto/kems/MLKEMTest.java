package com.github.jinahya.org_.bouncycastle.crypto.kems;

import com.github.jinahya.pqc.annotation.*;
import org.bouncycastle.crypto.generators.*;
import org.bouncycastle.crypto.kems.*;
import org.bouncycastle.crypto.params.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;

import java.security.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * ML-KEM with Bouncy Castle's own (lightweight) API, without the JCA.
 */
class MLKEMTest {

    /**
     * Returns Bouncy Castle's parameters for the ML-KEM parameter set of the given name, such as
     * {@code "ML-KEM-768"}.
     */
    private static MLKEMParameters parameters(final String parameterSet) {
        return switch (parameterSet) {
            case "ML-KEM-512" -> MLKEMParameters.ml_kem_512;
            case "ML-KEM-768" -> MLKEMParameters.ml_kem_768;
            case "ML-KEM-1024" -> MLKEMParameters.ml_kem_1024;
            default -> throw new IllegalArgumentException("unknown parameter set: " + parameterSet);
        };
    }

    /**
     * Alice generates a key pair, Bob encapsulates a secret with her public key, and Alice
     * decapsulates the ciphertext with her private key.
     */
    // Table 3. Sizes (in bytes) of keys and ciphertexts of ML-KEM
    @FIPS_203("https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=48")
    @DisplayName("ML-KEM: encapsulate and decapsulate (FIPS 203 Table 3 sizes)")
    @CsvSource({
            "ML-KEM-512,   800,  768",
            "ML-KEM-768,  1184, 1088",
            "ML-KEM-1024, 1568, 1568"
    })
    @ParameterizedTest
    void ML_KEM(final String parameterSet, final int encapsulationKeyLength,
                final int ciphertextLength) {
        // ----------------------------------------------------------------------------------- given
        // Alice: generates a key pair
        final var random = new SecureRandom();
        final var keyPairGenerator = new MLKEMKeyPairGenerator();
        keyPairGenerator.init(new MLKEMKeyGenerationParameters(random, parameters(parameterSet)));
        final var aliceKeyPair = keyPairGenerator.generateKeyPair();
        final var alicePublicKey = (MLKEMPublicKeyParameters) aliceKeyPair.getPublic();
        final var alicePrivateKey = (MLKEMPrivateKeyParameters) aliceKeyPair.getPrivate();
        // ------------------------------------------------------------------------------------ when
        // Bob: encapsulates a secret with Alice's public key; sends the ciphertext
        final var encapsulated = new MLKEMGenerator(random).generateEncapsulated(alicePublicKey);
        final var bobSecret = encapsulated.getSecret();
        final var ciphertext = encapsulated.getEncapsulation();
        // Alice: decapsulates the ciphertext with her private key
        final var aliceSecret = new MLKEMExtractor(alicePrivateKey).extractSecret(ciphertext);
        // ------------------------------------------------------------------------------------ then
        assertEquals(encapsulationKeyLength, alicePublicKey.getEncoded().length);
        assertEquals(ciphertextLength, ciphertext.length);
        assertEquals(32, bobSecret.length);
        assertArrayEquals(bobSecret, aliceSecret);
    }

    /**
     * A changed ciphertext doesn't fail; the decapsulation returns a different secret (implicit
     * rejection).
     */
    @FIPS_203
    @CNSA_20
    @DisplayName("ML-KEM-1024: a changed ciphertext gives a different secret")
    @Test
    void ML_KEM_1024_implicitRejection() {
        // ----------------------------------------------------------------------------------- given
        final var random = new SecureRandom();
        final var keyPairGenerator = new MLKEMKeyPairGenerator();
        keyPairGenerator.init(
                new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_1024));
        final var aliceKeyPair = keyPairGenerator.generateKeyPair();
        final var encapsulated =
                new MLKEMGenerator(random).generateEncapsulated(aliceKeyPair.getPublic());
        final var changed = encapsulated.getEncapsulation().clone();
        changed[0] ^= 1;
        // ------------------------------------------------------------------------------------ when
        final var alicePrivateKey = (MLKEMPrivateKeyParameters) aliceKeyPair.getPrivate();
        final var aliceSecret = new MLKEMExtractor(alicePrivateKey).extractSecret(changed);
        // ------------------------------------------------------------------------------------ then
        assertEquals(32, aliceSecret.length);
        assertFalse(Arrays.equals(encapsulated.getSecret(), aliceSecret));
    }
}
