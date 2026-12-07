package com.github.jinahya.org_.bouncycastle.crypto.signers;

import com.github.jinahya.pqc.annotation.*;
import org.bouncycastle.crypto.*;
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
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * ML-DSA between Bouncy Castle's own (lightweight) API and the JCA. The two sides exchange only the
 * public key, as X.509 bytes, and the signature.
 */
class MLDSAJcaInteropTest {

    @FIPS_204
    private static final String ALGORITHM_ML_DSA = "ML-DSA";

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
     * Returns the JCA provider of the given name: a new Bouncy Castle provider for {@code "BC"}, or
     * the registered provider of that name otherwise.
     */
    private static Provider provider(final String name) {
        return switch (name) {
            case "BC" -> new BouncyCastleProvider();
            default -> Objects.requireNonNull(Security.getProvider(name), name);
        };
    }

    /**
     * The lightweight API signs; a JCA provider verifies.
     */
    @FIPS_204
    @DisplayName("ML-DSA: the JCA verifies what the lightweight API signs")
    @CsvSource({
            "SUN, ML-DSA-44",
            "SUN, ML-DSA-65",
            "SUN, ML-DSA-87",
            "BC,  ML-DSA-44",
            "BC,  ML-DSA-65",
            "BC,  ML-DSA-87"
    })
    @ParameterizedTest
    void ML_DSA_lightweightToJca(final String verifierProvider, final String parameterSet)
            throws CryptoException, IOException, GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // signer (lightweight): generates a key pair; signs
        final var random = new SecureRandom();
        final var keyPairGenerator = new MLDSAKeyPairGenerator();
        keyPairGenerator.init(new MLDSAKeyGenerationParameters(random, parameters(parameterSet)));
        final var keyPair = keyPairGenerator.generateKeyPair();
        final var signer = new MLDSASigner();
        signer.init(true, new ParametersWithRandom(keyPair.getPrivate(), random));
        signer.update(MESSAGE, 0, MESSAGE.length);
        final var signed = signer.generateSignature();
        final var encodedPublicKey = SubjectPublicKeyInfoFactory
                .createSubjectPublicKeyInfo(keyPair.getPublic())
                .getEncoded();
        // ------------------------------------------------------------------------------------ when
        // verifier (JCA): reads the public key; verifies
        final var provider = provider(verifierProvider);
        final var publicKey = KeyFactory.getInstance(ALGORITHM_ML_DSA, provider)
                .generatePublic(new X509EncodedKeySpec(encodedPublicKey));
        final var verifier = Signature.getInstance(ALGORITHM_ML_DSA, provider);
        verifier.initVerify(publicKey);
        verifier.update(MESSAGE);
        final var verified = verifier.verify(signed);
        // ------------------------------------------------------------------------------------ then
        assertTrue(verified);
    }

    /**
     * A JCA provider signs; the lightweight API verifies.
     */
    @FIPS_204
    @DisplayName("ML-DSA: the lightweight API verifies what the JCA signs")
    @CsvSource({
            "SUN, ML-DSA-44",
            "SUN, ML-DSA-65",
            "SUN, ML-DSA-87",
            "BC,  ML-DSA-44",
            "BC,  ML-DSA-65",
            "BC,  ML-DSA-87"
    })
    @ParameterizedTest
    void ML_DSA_jcaToLightweight(final String signerProvider, final String parameterSet)
            throws IOException, GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // signer (JCA): generates a key pair; signs
        final var provider = provider(signerProvider);
        final var keyPair = KeyPairGenerator.getInstance(parameterSet, provider).generateKeyPair();
        final var signer = Signature.getInstance(ALGORITHM_ML_DSA, provider);
        signer.initSign(keyPair.getPrivate());
        signer.update(MESSAGE);
        final var signed = signer.sign();
        final var encodedPublicKey = keyPair.getPublic().getEncoded();
        // ------------------------------------------------------------------------------------ when
        // verifier (lightweight): reads the public key; verifies
        final var verifier = new MLDSASigner();
        verifier.init(false, PublicKeyFactory.createKey(encodedPublicKey));
        verifier.update(MESSAGE, 0, MESSAGE.length);
        final var verified = verifier.verifySignature(signed);
        // ------------------------------------------------------------------------------------ then
        assertTrue(verified);
    }
}
