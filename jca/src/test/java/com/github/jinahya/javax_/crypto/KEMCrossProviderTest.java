package com.github.jinahya.javax_.crypto;

import com.github.jinahya.pqc.annotation.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;

import javax.crypto.*;
import java.security.*;
import java.security.spec.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Key encapsulation across providers: one provider generates the key pair, the other encapsulates.
 */
class KEMCrossProviderTest {

    @FIPS_203
    private static final String ALGORITHM_ML_KEM = "ML-KEM";

    /**
     * The two providers interoperate. Alice generates her key pair with one provider and sends her
     * encapsulation key as bytes (X.509); Bob reads it and encapsulates with the other provider;
     * Alice decapsulates with her own.
     */
    @FIPS_203
    @DisplayName("ML-KEM: SunJCE and Bouncy Castle interoperate")
    @CsvSource({
            "SunJCE, BC,     ML-KEM-512",
            "SunJCE, BC,     ML-KEM-768",
            "SunJCE, BC,     ML-KEM-1024",
            "BC,     SunJCE, ML-KEM-512",
            "BC,     SunJCE, ML-KEM-768",
            "BC,     SunJCE, ML-KEM-1024"
    })
    @ParameterizedTest
    void ML_KEM(final String aliceProvider,
                final String bobProvider,
                final String parameterSet)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // Alice: generates a key pair; sends the encoded encapsulation key
        final var aliceKeyPair = KeyPairGenerator.getInstance(parameterSet, aliceProvider)
                .generateKeyPair();
        final var encodedEncapsulationKey = aliceKeyPair.getPublic().getEncoded();
        // ------------------------------------------------------------------------------------ when
        // Bob: reads the encapsulation key; encapsulates
        final var encapsulationKey = KeyFactory.getInstance(ALGORITHM_ML_KEM, bobProvider)
                .generatePublic(new X509EncodedKeySpec(encodedEncapsulationKey));
        final var encapsulated = KEM.getInstance(ALGORITHM_ML_KEM, bobProvider)
                .newEncapsulator(encapsulationKey)
                .encapsulate();
        // Alice: decapsulates
        final var aliceSecret = KEM.getInstance(ALGORITHM_ML_KEM, aliceProvider)
                .newDecapsulator(aliceKeyPair.getPrivate())
                .decapsulate(encapsulated.encapsulation());
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(), aliceSecret.getEncoded());
    }
}
