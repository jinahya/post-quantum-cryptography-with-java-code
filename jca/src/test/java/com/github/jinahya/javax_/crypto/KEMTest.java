package com.github.jinahya.javax_.crypto;

import com.github.jinahya.java_.security.*;
import com.github.jinahya.pqc.annotation.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.nio.charset.*;
import java.security.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * ML-KEM (FIPS 203) with the JCA {@link javax.crypto.KEM}: the sizes, fresh and implicitly rejected
 * secrets, wrong inputs, and deriving a symmetric key with HKDF.
 */
class KEMTest {

    @FIPS_203
    private static final String ALGORITHM_ML_KEM = "ML-KEM";

    @FIPS_203
    private static final String ALGORITHM_ML_KEM_512 = "ML-KEM-512";

    @FIPS_203
    private static final String ALGORITHM_ML_KEM_768 = "ML-KEM-768";

    // the size of ML-KEM's shared secret (K); the same for every parameter set
    @FIPS_203
    private static final int SHARED_SECRET_SIZE_ML_KEM = 256;

    private static final int SHARED_SECRET_BYTES_ML_KEM = SHARED_SECRET_SIZE_ML_KEM >> 3;

    private static final String ALGORITHM_AES = "AES";

    private static final int KEY_SIZE_AES_256 = 256;

    private static final int KEY_BYTES_AES_256 = KEY_SIZE_AES_256 >> 3;

    // ---------------------------------------------------------------------------------------------

    /**
     * ML-KEM (FIPS 203), which replaces DH, ECDH, XDH, and RSA key transport.
     * <p>
     * Only the receiver (Alice) generates a key pair. The sender (Bob) creates the shared secret
     * and sends it to Alice locked in a ciphertext.
     * <pre>
     * Alice                                   Bob
     * (ek, dk) = KeyGen()
     *              --- ek ------------------&gt;
     *                                         (K, c) = Encaps(ek)
     *              &lt;-------------------- c ---
     * K = Decaps(dk, c)
     * </pre>
     * The ciphertext sizes are from FIPS 203, Table 3; the shared secret is always
     * {@value #SHARED_SECRET_BYTES_ML_KEM} bytes.
     */
    // Table 3. Sizes (in bytes) of keys and ciphertexts of ML-KEM
    @FIPS_203("https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=48")
    @DisplayName("ML-KEM: encapsulate and decapsulate (FIPS 203 Table 3 sizes)")
    @CsvSource({
            "SunJCE, ML-KEM-512,   768",
            "SunJCE, ML-KEM-768,  1088",
            "SunJCE, ML-KEM-1024, 1568",
            "BC,     ML-KEM-512,   768",
            "BC,     ML-KEM-768,  1088",
            "BC,     ML-KEM-1024, 1568"
    })
    @ParameterizedTest
    void ML_KEM(final String provider, final String parameterSet, final int ciphertextLength)
            throws Throwable {
        // ----------------------------------------------------------------------------------- given
        // Alice: generates a key pair
        // publishes the encapsulation key (ek); keeps the decapsulation key (dk)
        final var aliceKeyPair = KeyPairGeneratorTestUtils.applyInstance(
                parameterSet, provider, KeyPairGenerator::generateKeyPair);
        // ------------------------------------------------------------------------------------ when
        // Bob: creates the shared secret (K) and the ciphertext (c) with Alice's ek; sends c
        // ALGORITHM_ML_KEM accepts a key of any parameter set
        final var encapsulated = KEMTestUtils.applyInstance(
                ALGORITHM_ML_KEM, provider,
                kem -> kem.newEncapsulator(aliceKeyPair.getPublic()).encapsulate());
        final var bobSecret = encapsulated.key();
        final var ciphertext = encapsulated.encapsulation();
        // Alice: recovers K from c with her dk
        final var aliceSecret = KEMTestUtils.applyInstance(
                ALGORITHM_ML_KEM, provider,
                kem -> kem.newDecapsulator(aliceKeyPair.getPrivate()).decapsulate(ciphertext));
        // ------------------------------------------------------------------------------------ then
        assertEquals(ciphertextLength, ciphertext.length);
        assertEquals(SHARED_SECRET_BYTES_ML_KEM, bobSecret.getEncoded().length);
        assertArrayEquals(bobSecret.getEncoded(), aliceSecret.getEncoded());
    }

    /**
     * Each encapsulation is randomized: encapsulating twice to the same key gives a different
     * shared secret and a different ciphertext.
     */
    @FIPS_203
    @DisplayName("ML-KEM: each encapsulation gives a fresh secret")
    @CsvSource({
            "SunJCE",
            "BC"
    })
    @ParameterizedTest
    void ML_KEM_freshEachEncapsulation(final String provider) throws Throwable {
        // ----------------------------------------------------------------------------------- given
        final var aliceKeyPair = KeyPairGeneratorTestUtils.applyInstance(
                ALGORITHM_ML_KEM_768, provider, KeyPairGenerator::generateKeyPair);
        final var encapsulator = KEMTestUtils.applyInstance(
                ALGORITHM_ML_KEM, provider, kem -> kem.newEncapsulator(aliceKeyPair.getPublic()));
        // ------------------------------------------------------------------------------------ when
        final var first = encapsulator.encapsulate();
        final var second = encapsulator.encapsulate();
        // ------------------------------------------------------------------------------------ then
        assertFalse(Arrays.equals(first.encapsulation(), second.encapsulation()));
        assertFalse(Arrays.equals(first.key().getEncoded(), second.key().getEncoded()));
    }

    /**
     * Implicit rejection (FIPS 203): decapsulating a changed ciphertext, or decapsulating with
     * someone else's decapsulation key, does not fail. It returns a different shared secret, so the
     * error shows up only later, when the two sides' keys do not match.
     */
    @FIPS_203
    @DisplayName("ML-KEM: implicit rejection gives a different secret")
    @CsvSource({
            "SunJCE",
            "BC"
    })
    @ParameterizedTest
    void ML_KEM_implicitRejection(final String provider) throws Throwable {
        // ----------------------------------------------------------------------------------- given
        final var aliceKeyPair = KeyPairGeneratorTestUtils.applyInstance(
                ALGORITHM_ML_KEM_768, provider, KeyPairGenerator::generateKeyPair);
        final var encapsulated = KEMTestUtils.applyInstance(
                ALGORITHM_ML_KEM, provider,
                kem -> kem.newEncapsulator(aliceKeyPair.getPublic()).encapsulate());
        final var bobSecret = encapsulated.key().getEncoded();
        // a ciphertext changed in transit
        final var changed = encapsulated.encapsulation().clone();
        changed[0] ^= 1;
        // someone else's decapsulation key
        final var eveKeyPair = KeyPairGeneratorTestUtils.applyInstance(
                ALGORITHM_ML_KEM_768, provider, KeyPairGenerator::generateKeyPair);
        // ------------------------------------------------------------------------------------ when
        final var fromChanged = KEMTestUtils.applyInstance(
                ALGORITHM_ML_KEM, provider,
                kem -> kem.newDecapsulator(aliceKeyPair.getPrivate()).decapsulate(changed));
        final var fromEve = KEMTestUtils.applyInstance(
                ALGORITHM_ML_KEM, provider,
                kem -> kem.newDecapsulator(eveKeyPair.getPrivate())
                        .decapsulate(encapsulated.encapsulation()));
        // ------------------------------------------------------------------------------------ then
        assertFalse(Arrays.equals(bobSecret, fromChanged.getEncoded()));
        assertFalse(Arrays.equals(bobSecret, fromEve.getEncoded()));
    }

    /**
     * A ciphertext of the wrong length is rejected outright.
     */
    @FIPS_203
    @DisplayName("ML-KEM: a ciphertext of the wrong length is rejected")
    @CsvSource({
            "SunJCE",
            "BC"
    })
    @ParameterizedTest
    void ML_KEM_wrongCiphertextLength(final String provider)
            throws Throwable {
        // ----------------------------------------------------------------------------------- given
        final var aliceKeyPair = KeyPairGeneratorTestUtils.applyInstance(
                ALGORITHM_ML_KEM_768, provider, KeyPairGenerator::generateKeyPair);
        final var decapsulator = KEMTestUtils.applyInstance(
                ALGORITHM_ML_KEM, provider, kem -> kem.newDecapsulator(aliceKeyPair.getPrivate()));
        // ------------------------------------------------------------------------------ when, then
        assertThrows(DecapsulateException.class, () -> decapsulator.decapsulate(new byte[100]));
    }

    /**
     * A sized name accepts only keys of its own parameter set. Bouncy Castle has no sized KEM
     * names, only {@value #ALGORITHM_ML_KEM}.
     */
    @FIPS_203
    @DisplayName("ML-KEM: a sized name rejects keys of another set")
    @Test
    void ML_KEM_sizedNameRejectsOtherParameterSet() throws Throwable {
        // ----------------------------------------------------------------------------------- given
        final var aliceKeyPair = KeyPairGeneratorTestUtils.applyInstance(
                ALGORITHM_ML_KEM_512, "SunJCE", KeyPairGenerator::generateKeyPair);
        // ------------------------------------------------------------------------------ when, then
        assertThrows(InvalidKeyException.class, () -> KEMTestUtils.applyInstance(
                ALGORITHM_ML_KEM_768, "SunJCE",
                kem -> kem.newEncapsulator(aliceKeyPair.getPublic())));
    }

    /**
     * Key establishment, end to end, with each ML-KEM parameter set (FIPS 203): after ML-KEM, both
     * sides derive an AES-256 key from the shared secret (K) with HKDF-SHA384 (RFC 5869). The info
     * binds the derived key to its purpose. Only ML-KEM-1024 is CNSA 2.0.
     * <pre>
     * Alice                                   Bob
     * (ek, dk) = KeyGen()
     *              --- ek ------------------&gt;
     *                                         (K, c) = Encaps(ek)
     *              &lt;-------------------- c ---
     * K = Decaps(dk, c)
     * key = HKDF(K, info)                     key = HKDF(K, info)
     * </pre>
     */
    @FIPS_203
    @DisplayName("ML-KEM, then HKDF: both sides derive the same AES-256 key")
    @CsvSource({
            "SunJCE, ML-KEM-512",
            "SunJCE, ML-KEM-768",
            "SunJCE, ML-KEM-1024",
            "BC,     ML-KEM-512",
            "BC,     ML-KEM-768",
            "BC,     ML-KEM-1024"
    })
    @ParameterizedTest
    void ML_KEM_thenHKDF(final String provider, final String parameterSet)
            throws Throwable {
        // ----------------------------------------------------------------------------------- given
        // Alice: generates a key pair
        // publishes the encapsulation key (ek); keeps the decapsulation key (dk)
        final var aliceKeyPair = KeyPairGeneratorTestUtils.applyInstance(
                parameterSet, provider, KeyPairGenerator::generateKeyPair);
        // ------------------------------------------------------------------------------------ when
        // Bob: creates the shared secret (K) and the ciphertext (c) with Alice's ek; sends c
        final var encapsulated = KEMTestUtils.applyInstance(
                ALGORITHM_ML_KEM, provider,
                kem -> kem.newEncapsulator(aliceKeyPair.getPublic()).encapsulate());
        final var bobSecret = encapsulated.key();
        // Alice: recovers K from c with her dk
        final var aliceSecret = KEMTestUtils.applyInstance(
                ALGORITHM_ML_KEM, provider,
                kem -> kem.newDecapsulator(aliceKeyPair.getPrivate())
                        .decapsulate(encapsulated.encapsulation()));
        // Both: derive an AES-256 key from K; the KDF comes from SunJCE in both cases
        final var info = "key establishment".getBytes(StandardCharsets.US_ASCII);
        final var kdf = KDF.getInstance("HKDF-SHA384", "SunJCE");
        final var bobKey = kdf.deriveKey(
                ALGORITHM_AES,
                HKDFParameterSpec.ofExtract().addIKM(bobSecret)
                        .thenExpand(info, KEY_BYTES_AES_256)
        );
        final var aliceKey = kdf.deriveKey(
                ALGORITHM_AES,
                HKDFParameterSpec.ofExtract().addIKM(aliceSecret)
                        .thenExpand(info, KEY_BYTES_AES_256)
        );
        // ------------------------------------------------------------------------------------ then
        assertEquals(ALGORITHM_AES, aliceKey.getAlgorithm());
        assertEquals(KEY_BYTES_AES_256, aliceKey.getEncoded().length);
        assertArrayEquals(bobKey.getEncoded(), aliceKey.getEncoded());
    }
}
