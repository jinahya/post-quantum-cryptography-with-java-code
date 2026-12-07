package com.github.jinahya.org_.bouncycastle.crypto.signers;

import com.github.jinahya.pqc.annotation.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.generators.*;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;

import java.nio.charset.*;
import java.security.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * ML-DSA with Bouncy Castle's own (lightweight) API, without the JCA.
 */
class MLDSATest {

    private static final byte[] MESSAGE = "hello, world".getBytes(StandardCharsets.US_ASCII);

    /**
     * Returns Bouncy Castle's parameters for the ML-DSA parameter set of the given name, such as
     * {@code "ML-DSA-65"}.
     */
    private static MLDSAParameters parameters(final String parameterSet) {
        return switch (parameterSet) {
            case "ML-DSA-44" -> MLDSAParameters.ml_dsa_44;
            case "ML-DSA-65" -> MLDSAParameters.ml_dsa_65;
            case "ML-DSA-87" -> MLDSAParameters.ml_dsa_87;
            default -> throw new IllegalArgumentException("unknown parameter set: " + parameterSet);
        };
    }

    /**
     * Generates a key pair, signs a message with the private key, and verifies the signature with
     * the public key. The public key and the signature have the sizes in FIPS 204, and a one-bit
     * change in the message fails the verification.
     */
    // Table 2. Sizes (in bytes) of keys and signatures of ML-DSA
    @FIPS_204("https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=26")
    @DisplayName("ML-DSA: sign and verify (FIPS 204 Table 2 sizes)")
    @CsvSource({
            "ML-DSA-44, 1312, 2420",
            "ML-DSA-65, 1952, 3309",
            "ML-DSA-87, 2592, 4627"
    })
    @ParameterizedTest
    void ML_DSA(final String parameterSet, final int publicKeyLength, final int signatureLength)
            throws CryptoException {
        // ----------------------------------------------------------------------------------- given
        final var random = new SecureRandom();
        final var keyPairGenerator = new MLDSAKeyPairGenerator();
        keyPairGenerator.init(new MLDSAKeyGenerationParameters(random, parameters(parameterSet)));
        final var keyPair = keyPairGenerator.generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var signer = new MLDSASigner();
        signer.init(true, new ParametersWithRandom(keyPair.getPrivate(), random));
        signer.update(MESSAGE, 0, MESSAGE.length);
        final var signed = signer.generateSignature();
        // ------------------------------------------------------------------------------------ then
        final var publicKey = (MLDSAPublicKeyParameters) keyPair.getPublic();
        assertEquals(publicKeyLength, publicKey.getEncoded().length);
        assertEquals(signatureLength, signed.length);
        final var verifier = new MLDSASigner();
        verifier.init(false, keyPair.getPublic());
        verifier.update(MESSAGE, 0, MESSAGE.length);
        assertTrue(verifier.verifySignature(signed));
        // a one-bit change in the message fails the verification
        final var changed = MESSAGE.clone();
        changed[0] ^= 1;
        verifier.update(changed, 0, changed.length);
        assertFalse(verifier.verifySignature(signed));
    }
}
