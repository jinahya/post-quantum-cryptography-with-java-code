package com.github.jinahya.org_.bouncycastle.crypto.signers;

import com.github.jinahya.pqc.annotation.*;
import org.bouncycastle.crypto.generators.*;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.*;
import org.bouncycastle.crypto.util.*;
import org.bouncycastle.jce.provider.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;

import java.io.*;
import java.nio.charset.*;
import java.security.*;
import java.security.spec.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * SLH-DSA between Bouncy Castle's own (lightweight) API and Bouncy Castle's JCA provider. The JDK
 * has no SLH-DSA, so the JCA side is Bouncy Castle only. The two sides exchange only the public
 * key, as X.509 bytes, and the signature.
 */
class SLHDSAJcaInteropTest {

    @FIPS_205
    private static final String ALGORITHM_SLH_DSA = "SLH-DSA";

    private static final byte[] MESSAGE = "hello, world".getBytes(StandardCharsets.US_ASCII);

    /**
     * Returns Bouncy Castle's parameters for the SLH-DSA parameter set of the given name, such as
     * {@code "SLH-DSA-SHA2-128F"}.
     */
    private static SLHDSAParameters parameters(final String parameterSet) {
        return switch (parameterSet) {
            case "SLH-DSA-SHA2-128F" -> SLHDSAParameters.sha2_128f;
            case "SLH-DSA-SHAKE-128F" -> SLHDSAParameters.shake_128f;
            default -> throw new IllegalArgumentException("unknown parameter set: " + parameterSet);
        };
    }

    /**
     * The lightweight API signs; Bouncy Castle's JCA provider verifies.
     */
    @FIPS_205
    @DisplayName("SLH-DSA: the JCA verifies what the lightweight API signs")
    @ValueSource(strings = {
            "SLH-DSA-SHA2-128F",
            "SLH-DSA-SHAKE-128F"
    })
    @ParameterizedTest
    void SLH_DSA_lightweightToJca(final String parameterSet)
            throws IOException, GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // signer (lightweight): generates a key pair; signs
        final var random = new SecureRandom();
        final var keyPairGenerator = new SLHDSAKeyPairGenerator();
        keyPairGenerator.init(new SLHDSAKeyGenerationParameters(random, parameters(parameterSet)));
        final var keyPair = keyPairGenerator.generateKeyPair();
        final var signer = new SLHDSASigner();
        signer.init(true, new ParametersWithRandom(keyPair.getPrivate(), random));
        final var signed = signer.generateSignature(MESSAGE);
        final var encodedPublicKey = SubjectPublicKeyInfoFactory
                .createSubjectPublicKeyInfo(keyPair.getPublic())
                .getEncoded();
        // ------------------------------------------------------------------------------------ when
        // verifier (JCA): reads the public key; verifies
        final var provider = new BouncyCastleProvider();
        final var publicKey = KeyFactory.getInstance(ALGORITHM_SLH_DSA, provider)
                .generatePublic(new X509EncodedKeySpec(encodedPublicKey));
        final var verifier = Signature.getInstance(ALGORITHM_SLH_DSA, provider);
        verifier.initVerify(publicKey);
        verifier.update(MESSAGE);
        final var verified = verifier.verify(signed);
        // ------------------------------------------------------------------------------------ then
        assertTrue(verified);
    }

    /**
     * Bouncy Castle's JCA provider signs; the lightweight API verifies.
     */
    @FIPS_205
    @DisplayName("SLH-DSA: the lightweight API verifies what the JCA signs")
    @ValueSource(strings = {
            "SLH-DSA-SHA2-128F",
            "SLH-DSA-SHAKE-128F"
    })
    @ParameterizedTest
    void SLH_DSA_jcaToLightweight(final String parameterSet)
            throws IOException, GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // signer (JCA): generates a key pair; signs
        final var provider = new BouncyCastleProvider();
        final var keyPair = KeyPairGenerator.getInstance(parameterSet, provider).generateKeyPair();
        final var signer = Signature.getInstance(ALGORITHM_SLH_DSA, provider);
        signer.initSign(keyPair.getPrivate());
        signer.update(MESSAGE);
        final var signed = signer.sign();
        final var encodedPublicKey = keyPair.getPublic().getEncoded();
        // ------------------------------------------------------------------------------------ when
        // verifier (lightweight): reads the public key; verifies
        final var verifier = new SLHDSASigner();
        verifier.init(false, PublicKeyFactory.createKey(encodedPublicKey));
        final var verified = verifier.verifySignature(MESSAGE, signed);
        // ------------------------------------------------------------------------------------ then
        assertTrue(verified);
    }
}
