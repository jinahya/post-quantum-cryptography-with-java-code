package com.github.jinahya.org_.bouncycastle.crypto.kems;

import com.github.jinahya.pqc.annotation.*;
import org.bouncycastle.crypto.generators.*;
import org.bouncycastle.crypto.kems.*;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.util.*;
import org.bouncycastle.jce.provider.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;

import javax.crypto.*;
import java.io.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * ML-KEM between Bouncy Castle's own (lightweight) API and the JCA. The two sides exchange only the
 * encapsulation key, as X.509 bytes, and the ciphertext.
 */
class MLKEMJcaInteropTest {

    @FIPS_203
    private static final String ALGORITHM_ML_KEM = "ML-KEM";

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
     * Alice uses the lightweight API; Bob uses a JCA provider.
     */
    @FIPS_203
    @DisplayName("ML-KEM: the lightweight API decapsulates what the JCA encapsulates")
    @CsvSource({
            "SunJCE, ML-KEM-512",
            "SunJCE, ML-KEM-768",
            "SunJCE, ML-KEM-1024",
            "BC,     ML-KEM-512",
            "BC,     ML-KEM-768",
            "BC,     ML-KEM-1024"
    })
    @ParameterizedTest
    void ML_KEM_lightweightToJca(final String bobProvider, final String parameterSet)
            throws IOException, GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // Alice (lightweight): generates a key pair; sends the encoded encapsulation key
        final var keyPairGenerator = new MLKEMKeyPairGenerator();
        keyPairGenerator.init(
                new MLKEMKeyGenerationParameters(new SecureRandom(), parameters(parameterSet)));
        final var aliceKeyPair = keyPairGenerator.generateKeyPair();
        final var encodedEncapsulationKey = SubjectPublicKeyInfoFactory
                .createSubjectPublicKeyInfo(aliceKeyPair.getPublic())
                .getEncoded();
        // ------------------------------------------------------------------------------------ when
        // Bob (JCA): reads the encapsulation key; encapsulates
        final var provider = provider(bobProvider);
        final var encapsulationKey = KeyFactory.getInstance(ALGORITHM_ML_KEM, provider)
                .generatePublic(new X509EncodedKeySpec(encodedEncapsulationKey));
        final var encapsulated = KEM.getInstance(ALGORITHM_ML_KEM, provider)
                .newEncapsulator(encapsulationKey)
                .encapsulate();
        // Alice (lightweight): decapsulates
        final var alicePrivateKey = (MLKEMPrivateKeyParameters) aliceKeyPair.getPrivate();
        final var aliceSecret = new MLKEMExtractor(alicePrivateKey)
                .extractSecret(encapsulated.encapsulation());
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(), aliceSecret);
    }

    /**
     * Alice uses a JCA provider; Bob uses the lightweight API.
     */
    @FIPS_203
    @DisplayName("ML-KEM: the JCA decapsulates what the lightweight API encapsulates")
    @CsvSource({
            "SunJCE, ML-KEM-512",
            "SunJCE, ML-KEM-768",
            "SunJCE, ML-KEM-1024",
            "BC,     ML-KEM-512",
            "BC,     ML-KEM-768",
            "BC,     ML-KEM-1024"
    })
    @ParameterizedTest
    void ML_KEM_jcaToLightweight(final String aliceProvider, final String parameterSet)
            throws IOException, GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // Alice (JCA): generates a key pair; sends the encoded encapsulation key
        final var provider = provider(aliceProvider);
        final var aliceKeyPair = KeyPairGenerator.getInstance(parameterSet, provider)
                .generateKeyPair();
        final var encodedEncapsulationKey = aliceKeyPair.getPublic().getEncoded();
        // ------------------------------------------------------------------------------------ when
        // Bob (lightweight): reads the encapsulation key; encapsulates
        final var encapsulationKey = PublicKeyFactory.createKey(encodedEncapsulationKey);
        final var encapsulated = new MLKEMGenerator(new SecureRandom())
                .generateEncapsulated(encapsulationKey);
        // Alice (JCA): decapsulates
        final var aliceSecret = KEM.getInstance(ALGORITHM_ML_KEM, provider)
                .newDecapsulator(aliceKeyPair.getPrivate())
                .decapsulate(encapsulated.getEncapsulation());
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.getSecret(), aliceSecret.getEncoded());
    }
}
