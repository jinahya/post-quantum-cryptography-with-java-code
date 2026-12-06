package com.github.jinahya.org_.bouncycastle.crypto.signers;

import com.github.jinahya.pqc.annotation.FIPS_205;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SLH-DSA with Bouncy Castle's own (lightweight) API, without the JCA.
 */
class SLHDSATest {

    private static final byte[] MESSAGE = "hello, world".getBytes(StandardCharsets.US_ASCII);

    private static SLHDSAParameters parameters(final String parameterSet) {
        return switch (parameterSet) {
            case "SLH-DSA-SHA2-128s" -> SLHDSAParameters.sha2_128s;
            case "SLH-DSA-SHAKE-128s" -> SLHDSAParameters.shake_128s;
            case "SLH-DSA-SHA2-128f" -> SLHDSAParameters.sha2_128f;
            case "SLH-DSA-SHAKE-128f" -> SLHDSAParameters.shake_128f;
            case "SLH-DSA-SHA2-192s" -> SLHDSAParameters.sha2_192s;
            case "SLH-DSA-SHAKE-192s" -> SLHDSAParameters.shake_192s;
            case "SLH-DSA-SHA2-192f" -> SLHDSAParameters.sha2_192f;
            case "SLH-DSA-SHAKE-192f" -> SLHDSAParameters.shake_192f;
            case "SLH-DSA-SHA2-256s" -> SLHDSAParameters.sha2_256s;
            case "SLH-DSA-SHAKE-256s" -> SLHDSAParameters.shake_256s;
            case "SLH-DSA-SHA2-256f" -> SLHDSAParameters.sha2_256f;
            case "SLH-DSA-SHAKE-256f" -> SLHDSAParameters.shake_256f;
            default -> throw new IllegalArgumentException("unknown parameter set: " + parameterSet);
        };
    }

    @CsvSource({
            "SLH-DSA-SHA2-128s,  32,  7856",
            "SLH-DSA-SHAKE-128s, 32,  7856",
            "SLH-DSA-SHA2-128f,  32, 17088",
            "SLH-DSA-SHAKE-128f, 32, 17088",
            "SLH-DSA-SHA2-192s,  48, 16224",
            "SLH-DSA-SHAKE-192s, 48, 16224",
            "SLH-DSA-SHA2-192f,  48, 35664",
            "SLH-DSA-SHAKE-192f, 48, 35664",
            "SLH-DSA-SHA2-256s,  64, 29792",
            "SLH-DSA-SHAKE-256s, 64, 29792",
            "SLH-DSA-SHA2-256f,  64, 49856",
            "SLH-DSA-SHAKE-256f, 64, 49856"
    })
    @DisplayName("SLH-DSA: sign and verify (FIPS 205 Table 2 sizes)")
    @ParameterizedTest
    // Table 2. SLH-DSA parameter sets
    @FIPS_205("https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=53")
    void SLH_DSA(final String parameterSet, final int publicKeyLength, final int signatureLength) {
        // ----------------------------------------------------------------------------------- given
        final var random = new SecureRandom();
        final var keyPairGenerator = new SLHDSAKeyPairGenerator();
        keyPairGenerator.init(new SLHDSAKeyGenerationParameters(random, parameters(parameterSet)));
        final var keyPair = keyPairGenerator.generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var signer = new SLHDSASigner();
        signer.init(true, new ParametersWithRandom(keyPair.getPrivate(), random));
        final var signature = signer.generateSignature(MESSAGE);
        // ------------------------------------------------------------------------------------ then
        final var publicKey = (SLHDSAPublicKeyParameters) keyPair.getPublic();
        assertEquals(publicKeyLength, publicKey.getEncoded().length);
        assertEquals(signatureLength, signature.length);
        final var verifier = new SLHDSASigner();
        verifier.init(false, keyPair.getPublic());
        assertTrue(verifier.verifySignature(MESSAGE, signature));
        // a one-bit change in the message fails the verification
        final var changed = MESSAGE.clone();
        changed[0] ^= 1;
        assertFalse(verifier.verifySignature(changed, signature));
    }
}
