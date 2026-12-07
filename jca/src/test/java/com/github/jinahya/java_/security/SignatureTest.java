package com.github.jinahya.java_.security;

import com.github.jinahya.pqc.annotation.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;

import java.nio.charset.*;
import java.security.*;
import java.security.spec.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Signatures with the JCA: the algorithms ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) replace, and the
 * two themselves, with the JDK and with Bouncy Castle.
 */
class SignatureTest {

    private static final String ALGORITHM_RSASSA_PSS = "RSASSA-PSS";

    @FIPS_205
    private static final String ALGORITHM_SLH_DSA = "SLH-DSA";

    // ---------------------------------------------------------------------------------------------

    private static final byte[] MESSAGE = "Hello, World!".getBytes(StandardCharsets.US_ASCII);

    /**
     * Signs {@link #MESSAGE} with the private key and verifies the signature with the public key.
     * Checks that the signature verifies and that a changed message does not.
     * <p>
     * Returns the signature.
     */
    private static byte[] signAndVerify(final Signature signature, final KeyPair keyPair)
            throws GeneralSecurityException {
        signature.initSign(keyPair.getPrivate());
        signature.update(MESSAGE);
        final var signed = signature.sign();
        signature.initVerify(keyPair.getPublic());
        signature.update(MESSAGE);
        assertTrue(signature.verify(signed));
        final var changed = MESSAGE.clone();
        changed[0] ^= 1;
        signature.initVerify(keyPair.getPublic());
        signature.update(changed);
        assertFalse(signature.verify(signed));
        return signed;
    }

    // ---------------------------------------------------------------- replaced by ML-DSA / SLH-DSA

    /**
     * RSA signatures (PKCS #1 v1.5). Shor's algorithm breaks RSA.
     */
    @DisplayName("RSA (PKCS #1 v1.5), replaced by ML-DSA")
    @CsvSource({
            "SunRsaSign, 2048, SHA256withRSA",
            "SunRsaSign, 3072, SHA384withRSA",
            "BC,         2048, SHA256withRSA",
            "BC,         3072, SHA384withRSA"
    })
    @ParameterizedTest
    void RSA(final String provider, final int keySize, final String algorithm)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var keyPairGenerator = KeyPairGenerator.getInstance("RSA", provider);
        keyPairGenerator.initialize(keySize);
        final var keyPair = keyPairGenerator.generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var signed = signAndVerify(Signature.getInstance(algorithm, provider), keyPair);
        // ------------------------------------------------------------------------------------ then
        assertEquals(keySize / Byte.SIZE, signed.length);
    }

    /**
     * RSA signatures with the probabilistic signature scheme (RSASSA-PSS). The parameters must be
     * set explicitly: SHA-256, MGF1 with SHA-256, and a 32-byte salt.
     */
    @DisplayName("RSASSA-PSS, replaced by ML-DSA")
    @CsvSource({
            "SunRsaSign, 3072",
            "BC,         3072"
    })
    @ParameterizedTest
    void RSASSA_PSS(final String provider, final int keySize)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var keyPairGenerator = KeyPairGenerator.getInstance(ALGORITHM_RSASSA_PSS, provider);
        keyPairGenerator.initialize(keySize);
        final var keyPair = keyPairGenerator.generateKeyPair();
        final var signature = Signature.getInstance(ALGORITHM_RSASSA_PSS, provider);
        signature.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32,
                                                    PSSParameterSpec.TRAILER_FIELD_BC));
        // ------------------------------------------------------------------------------------ when
        final var signed = signAndVerify(signature, keyPair);
        // ------------------------------------------------------------------------------------ then
        assertEquals(keySize / Byte.SIZE, signed.length);
    }

    /**
     * ECDSA over the NIST curves. CNSA 1.0 used ECDSA with P-384 (secp384r1).
     */
    @DisplayName("ECDSA, replaced by ML-DSA")
    @CsvSource({
            "SunEC, secp256r1, SHA256withECDSA",
            "SunEC, secp384r1, SHA384withECDSA",
            "BC,    secp256r1, SHA256withECDSA",
            "BC,    secp384r1, SHA384withECDSA"
    })
    @ParameterizedTest
    void ECDSA(final String provider,
               final String curve,
               final String algorithm)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var keyPairGenerator = KeyPairGenerator.getInstance("EC", provider);
        keyPairGenerator.initialize(new ECGenParameterSpec(curve));
        final var keyPair = keyPairGenerator.generateKeyPair();
        // ------------------------------------------------------------------------------ when, then
        signAndVerify(Signature.getInstance(algorithm, provider), keyPair);
    }

    /**
     * EdDSA (RFC 8032) over Ed25519 and Ed448. Signatures are 64 and 114 bytes.
     */
    @DisplayName("EdDSA, replaced by ML-DSA")
    @CsvSource({
            "SunEC, Ed25519,  64",
            "SunEC, Ed448,   114",
            "BC,    Ed25519,  64",
            "BC,    Ed448,   114"
    })
    @ParameterizedTest
    void EdDSA(final String provider,
               final String algorithm,
               final int signatureLength)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(algorithm, provider).generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var signed = signAndVerify(Signature.getInstance(algorithm, provider), keyPair);
        // ------------------------------------------------------------------------------------ then
        assertEquals(signatureLength, signed.length);
    }

    /**
     * DSA. FIPS 186-5 no longer approves DSA for generating signatures; shown for completeness.
     * <p>
     * JDK only: given only a key size, Bouncy Castle generates new domain parameters (p, q, g),
     * which is slow, as with Diffie-Hellman.
     */
    @DisplayName("DSA, no longer approved for signing")
    @CsvSource({
            "SUN, 2048, SHA256withDSA"
    })
    @ParameterizedTest
    void DSA(final String provider, final int keySize, final String algorithm)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var keyPairGenerator = KeyPairGenerator.getInstance("DSA", provider);
        keyPairGenerator.initialize(keySize);
        final var keyPair = keyPairGenerator.generateKeyPair();
        // ------------------------------------------------------------------------------ when, then
        signAndVerify(Signature.getInstance(algorithm, provider), keyPair);
    }

    // ------------------------------------------------------------------------------------- the PQC

    /**
     * ML-DSA (FIPS 204), the general-purpose replacement for RSA, ECDSA, and EdDSA signatures. The
     * signature sizes are from FIPS 204, Table 2.
     */
    // Table 2. Sizes (in bytes) of keys and signatures of ML-DSA
    @FIPS_204("https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=26")
    @DisplayName("ML-DSA: sign and verify (FIPS 204 Table 2 sizes)")
    @CsvSource({
            "SUN, ML-DSA-44, 2420",
            "SUN, ML-DSA-65, 3309",
            "SUN, ML-DSA-87, 4627",
            "BC,  ML-DSA-44, 2420",
            "BC,  ML-DSA-65, 3309",
            "BC,  ML-DSA-87, 4627"
    })
    @ParameterizedTest
    void ML_DSA(final String provider,
                final String parameterSet,
                final int signatureLength)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(parameterSet, provider).generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        // "ML-DSA" accepts a key of any parameter set
        final var signed = signAndVerify(Signature.getInstance("ML-DSA", provider), keyPair);
        // ------------------------------------------------------------------------------------ then
        assertEquals(signatureLength, signed.length);
    }

    /**
     * SLH-DSA (FIPS 205), the conservative, hash-based replacement. Its security rests only on the
     * hash function. "s" sets give small signatures and slow signing; "f" sets give fast signing
     * and large signatures. The signature sizes are from FIPS 205, Table 2.
     * <p>
     * Bouncy Castle only; see {@link #SLH_DSA_notInJdk()}.
     */
    // Table 2. SLH-DSA parameter sets
    @FIPS_205("https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=53")
    @DisplayName("SLH-DSA: sign and verify with Bouncy Castle")
    @CsvSource({
            "BC, SLH-DSA-SHA2-128S,   7856",
            "BC, SLH-DSA-SHA2-128F,  17088",
            "BC, SLH-DSA-SHA2-192S,  16224",
            "BC, SLH-DSA-SHA2-192F,  35664",
            "BC, SLH-DSA-SHA2-256S,  29792",
            "BC, SLH-DSA-SHA2-256F,  49856",
            "BC, SLH-DSA-SHAKE-128S,  7856",
            "BC, SLH-DSA-SHAKE-128F, 17088",
            "BC, SLH-DSA-SHAKE-192S, 16224",
            "BC, SLH-DSA-SHAKE-192F, 35664",
            "BC, SLH-DSA-SHAKE-256S, 29792",
            "BC, SLH-DSA-SHAKE-256F, 49856"
    })
    @ParameterizedTest
    void SLH_DSA(final String provider,
                 final String parameterSet,
                 final int signatureLength)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(parameterSet, provider).generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var signed =
                signAndVerify(Signature.getInstance(ALGORITHM_SLH_DSA, provider), keyPair);
        // ------------------------------------------------------------------------------------ then
        assertEquals(signatureLength, signed.length);
    }

    /**
     * The JDK has no SLH-DSA: the SUN provider, which has ML-DSA and HSS/LMS, has no SLH-DSA.
     */
    @FIPS_205
    @DisplayName("SLH-DSA: the JDK has none")
    @Test
    void SLH_DSA_notInJdk() {
        // ------------------------------------------------------------------------------ when, then
        assertThrows(NoSuchAlgorithmException.class,
                     () -> Signature.getInstance(ALGORITHM_SLH_DSA, "SUN"));
        assertThrows(NoSuchAlgorithmException.class,
                     () -> KeyPairGenerator.getInstance(ALGORITHM_SLH_DSA, "SUN"));
    }

    /**
     * The JDK cannot generate HSS/LMS keys, so it cannot sign.
     */
    @SP_800_208
    @DisplayName("HSS/LMS: the JDK cannot generate keys")
    @Test
    void HSS_LMS_notGeneratedInJdk() {
        // ------------------------------------------------------------------------------ when, then
        assertThrows(NoSuchAlgorithmException.class,
                     () -> KeyPairGenerator.getInstance("HSS/LMS", "SUN"));
    }
}
