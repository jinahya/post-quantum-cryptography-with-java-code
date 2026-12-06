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

    private static MLKEMParameters parameters(final String parameterSet) {
        return switch (parameterSet) {
            case "ML-KEM-512" -> MLKEMParameters.ml_kem_512;
            case "ML-KEM-768" -> MLKEMParameters.ml_kem_768;
            case "ML-KEM-1024" -> MLKEMParameters.ml_kem_1024;
            default -> throw new IllegalArgumentException("unknown parameter set: " + parameterSet);
        };
    }

    private static Provider provider(final String name) {
        return switch (name) {
            case "BC" -> new BouncyCastleProvider();
            default -> Objects.requireNonNull(Security.getProvider(name), name);
        };
    }

    /**
     * Alice uses the lightweight API; Bob uses a JCA provider.
     */
    @CsvSource({
            "SunJCE, ML-KEM-512",
            "SunJCE, ML-KEM-768",
            "SunJCE, ML-KEM-1024",
            "BC,     ML-KEM-512",
            "BC,     ML-KEM-768",
            "BC,     ML-KEM-1024"
    })
    @DisplayName("ML-KEM: the lightweight API decapsulates what the JCA encapsulates")
    @ParameterizedTest
    @FIPS_203
    void ML_KEM_lightweightToJca(final String bobProvider, final String parameterSet)
            throws IOException, GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // Alice (lightweight): generates a key pair; sends the encoded encapsulation key
        final var keyPairGenerator = new MLKEMKeyPairGenerator();
        keyPairGenerator.init(
                new MLKEMKeyGenerationParameters(new SecureRandom(), parameters(parameterSet)));
        final var alicePair = keyPairGenerator.generateKeyPair();
        final var encodedEncapsulationKey = SubjectPublicKeyInfoFactory
                .createSubjectPublicKeyInfo(alicePair.getPublic())
                .getEncoded();
        // ------------------------------------------------------------------------------------ when
        // Bob (JCA): reads the encapsulation key; encapsulates
        final var provider = provider(bobProvider);
        final var encapsulationKey = KeyFactory.getInstance("ML-KEM", provider)
                .generatePublic(new X509EncodedKeySpec(encodedEncapsulationKey));
        final var encapsulated = KEM.getInstance("ML-KEM", provider)
                .newEncapsulator(encapsulationKey)
                .encapsulate();
        // Alice (lightweight): decapsulates
        final var alicePrivate = (MLKEMPrivateKeyParameters) alicePair.getPrivate();
        final var aliceSecret = new MLKEMExtractor(alicePrivate)
                .extractSecret(encapsulated.encapsulation());
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(), aliceSecret);
    }

    /**
     * Alice uses a JCA provider; Bob uses the lightweight API.
     */
    @CsvSource({
            "SunJCE, ML-KEM-512",
            "SunJCE, ML-KEM-768",
            "SunJCE, ML-KEM-1024",
            "BC,     ML-KEM-512",
            "BC,     ML-KEM-768",
            "BC,     ML-KEM-1024"
    })
    @DisplayName("ML-KEM: the JCA decapsulates what the lightweight API encapsulates")
    @ParameterizedTest
    @FIPS_203
    void ML_KEM_jcaToLightweight(final String aliceProvider, final String parameterSet)
            throws IOException, GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // Alice (JCA): generates a key pair; sends the encoded encapsulation key
        final var provider = provider(aliceProvider);
        final var alicePair = KeyPairGenerator.getInstance(parameterSet, provider)
                .generateKeyPair();
        final var encodedEncapsulationKey = alicePair.getPublic().getEncoded();
        // ------------------------------------------------------------------------------------ when
        // Bob (lightweight): reads the encapsulation key; encapsulates
        final var encapsulationKey = PublicKeyFactory.createKey(encodedEncapsulationKey);
        final var encapsulated = new MLKEMGenerator(new SecureRandom())
                .generateEncapsulated(encapsulationKey);
        // Alice (JCA): decapsulates
        final var aliceSecret = KEM.getInstance("ML-KEM", provider)
                .newDecapsulator(alicePair.getPrivate())
                .decapsulate(encapsulated.getEncapsulation());
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.getSecret(), aliceSecret.getEncoded());
    }
}
