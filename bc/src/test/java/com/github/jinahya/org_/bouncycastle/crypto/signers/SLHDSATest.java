package com.github.jinahya.org_.bouncycastle.crypto.signers;

import com.github.jinahya.pqc.annotation.*;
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
 * SLH-DSA with Bouncy Castle's own (lightweight) API, without the JCA.
 */
class SLHDSATest {

    private static final byte[] MESSAGE = "hello, world".getBytes(StandardCharsets.US_ASCII);

    /**
     * Returns Bouncy Castle's parameters for the SLH-DSA parameter set of the given name, such as
     * {@code "SLH-DSA-SHA2-128f"}.
     */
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

    /**
     * Generates a key pair, signs a message with the private key, and verifies the signature with
     * the public key. The public key and the signature have the sizes in FIPS 205, and a one-bit
     * change in the message fails the verification.
     */
    // Table 2. SLH-DSA parameter sets
    @FIPS_205("https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=53")
    @DisplayName("SLH-DSA: sign and verify (FIPS 205 Table 2 sizes)")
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
    @ParameterizedTest
    void SLH_DSA(final String parameterSet, final int publicKeyLength, final int signatureLength) {
        // ----------------------------------------------------------------------------------- given
        final var random = new SecureRandom();
        final var keyPairGenerator = new SLHDSAKeyPairGenerator();
        keyPairGenerator.init(new SLHDSAKeyGenerationParameters(random, parameters(parameterSet)));
        final var keyPair = keyPairGenerator.generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var signer = new SLHDSASigner();
        signer.init(true, new ParametersWithRandom(keyPair.getPrivate(), random));
        final var signed = signer.generateSignature(MESSAGE);
        // ------------------------------------------------------------------------------------ then
        final var publicKey = (SLHDSAPublicKeyParameters) keyPair.getPublic();
        assertEquals(publicKeyLength, publicKey.getEncoded().length);
        assertEquals(signatureLength, signed.length);
        final var verifier = new SLHDSASigner();
        verifier.init(false, keyPair.getPublic());
        assertTrue(verifier.verifySignature(MESSAGE, signed));
        // a one-bit change in the message fails the verification
        final var changed = MESSAGE.clone();
        changed[0] ^= 1;
        assertFalse(verifier.verifySignature(changed, signed));
    }
}
