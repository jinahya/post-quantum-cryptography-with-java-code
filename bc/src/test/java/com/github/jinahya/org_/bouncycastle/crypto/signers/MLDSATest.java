package com.github.jinahya.org_.bouncycastle.crypto.signers;

import com.github.jinahya.pqc.annotation.FIPS_204;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ML-DSA with Bouncy Castle's own (lightweight) API, without the JCA.
 */
class MLDSATest {

    private static final byte[] MESSAGE = "hello, world".getBytes(StandardCharsets.US_ASCII);

    private static MLDSAParameters parameters(final String parameterSet) {
        return switch (parameterSet) {
            case "ML-DSA-44" -> MLDSAParameters.ml_dsa_44;
            case "ML-DSA-65" -> MLDSAParameters.ml_dsa_65;
            case "ML-DSA-87" -> MLDSAParameters.ml_dsa_87;
            default -> throw new IllegalArgumentException("unknown parameter set: " + parameterSet);
        };
    }

    @CsvSource({
            "ML-DSA-44, 1312, 2420",
            "ML-DSA-65, 1952, 3309",
            "ML-DSA-87, 2592, 4627"
    })
    @DisplayName("ML-DSA: sign and verify (FIPS 204 Table 2 sizes)")
    @ParameterizedTest
    // Table 2. Sizes (in bytes) of keys and signatures of ML-DSA
    @FIPS_204("https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=26")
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
        final var signature = signer.generateSignature();
        // ------------------------------------------------------------------------------------ then
        final var publicKey = (MLDSAPublicKeyParameters) keyPair.getPublic();
        assertEquals(publicKeyLength, publicKey.getEncoded().length);
        assertEquals(signatureLength, signature.length);
        final var verifier = new MLDSASigner();
        verifier.init(false, keyPair.getPublic());
        verifier.update(MESSAGE, 0, MESSAGE.length);
        assertTrue(verifier.verifySignature(signature));
        // a one-bit change in the message fails the verification
        final var changed = MESSAGE.clone();
        changed[0] ^= 1;
        verifier.update(changed, 0, changed.length);
        assertFalse(verifier.verifySignature(signature));
    }
}
