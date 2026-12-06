package com.github.jinahya.java_.security;

import com.github.jinahya.pqc.annotation.*;
import org.jspecify.annotations.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;

import java.nio.charset.*;
import java.security.*;
import java.security.spec.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Signatures across providers: one provider signs, the other verifies.
 */
class SignatureCrossProviderTest {

    private static final byte[] MESSAGE = "Hello, World!".getBytes(StandardCharsets.US_ASCII);

    /**
     * ML-DSA (FIPS 204) between the JDK and Bouncy Castle. The signer's provider generates the key
     * pair and signs; the verifier's provider reads the public key from its X.509 encoding and
     * verifies.
     */
    @CsvSource({
            "SUN, BC,  ML-DSA-44",
            "SUN, BC,  ML-DSA-65",
            "SUN, BC,  ML-DSA-87",
            "BC,  SUN, ML-DSA-44",
            "BC,  SUN, ML-DSA-65",
            "BC,  SUN, ML-DSA-87"
    })
    @DisplayName("ML-DSA: the JDK and Bouncy Castle verify each other's signatures")
    @ParameterizedTest
    @FIPS_204
    void ML_DSA(final @Nullable String signerProvider,
                final @Nullable String verifierProvider,
                final @Nullable String parameterSet)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // signer: generates a key pair; signs; sends the encoded public key and the signature
        final var keyPair = KeyPairGenerator.getInstance(parameterSet, signerProvider)
                .generateKeyPair();
        final var signer = Signature.getInstance("ML-DSA", signerProvider);
        signer.initSign(keyPair.getPrivate());
        signer.update(MESSAGE);
        final var signed = signer.sign();
        final var encodedPublicKey = keyPair.getPublic().getEncoded();
        // ------------------------------------------------------------------------------------ when
        // verifier: reads the public key; verifies
        final var publicKey = KeyFactory.getInstance("ML-DSA", verifierProvider)
                .generatePublic(new X509EncodedKeySpec(encodedPublicKey));
        final var verifier = Signature.getInstance("ML-DSA", verifierProvider);
        verifier.initVerify(publicKey);
        verifier.update(MESSAGE);
        final var verified = verifier.verify(signed);
        // ------------------------------------------------------------------------------------ then
        assertTrue(verified);
    }

    /**
     * LMS (SP 800-208), a stateful hash-based signature. Each signature uses up one one-time key,
     * so the private key changes with every signature and must never be reused or restored from a
     * copy.
     * <p>
     * The JDK can only verify HSS/LMS signatures. Bouncy Castle generates the key pair and signs;
     * the JDK verifies, after reading Bouncy Castle's public key from its X.509 encoding.
     */
    @DisplayName("HSS/LMS: Bouncy Castle signs, the JDK verifies")
    @Test
    @SP_800_208
    void HSS_LMS() throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // signer (Bouncy Castle): generates a key pair with the default parameters; signs
        final var keyPair = KeyPairGenerator.getInstance("LMS", "BC").generateKeyPair();
        final var signer = Signature.getInstance("LMS", "BC");
        signer.initSign(keyPair.getPrivate());
        signer.update(MESSAGE);
        final var signed = signer.sign();
        // ------------------------------------------------------------------------------------ when
        // verifier (JDK): reads the public key; verifies
        final var publicKey = KeyFactory.getInstance("HSS/LMS", "SUN")
                .generatePublic(new X509EncodedKeySpec(keyPair.getPublic().getEncoded()));
        final var verifier = Signature.getInstance("HSS/LMS", "SUN");
        verifier.initVerify(publicKey);
        verifier.update(MESSAGE);
        final var verified = verifier.verify(signed);
        // ------------------------------------------------------------------------------------ then
        assertTrue(verified);
    }
}
