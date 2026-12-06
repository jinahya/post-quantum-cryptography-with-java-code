package com.github.jinahya.java_.security;

import org.jspecify.annotations.Nullable;
import com.github.jinahya.pqc.annotation.FIPS_204;
import com.github.jinahya.pqc.annotation.FIPS_205;
import com.github.jinahya.pqc.annotation.SP_800_208;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SignatureTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#signature-algorithms
    static final List<String> ALGORITHMS = List.of(
            "EdDSA",
            "Ed25519",
            "Ed448",
            "HSS/LMS",
            "ML-DSA",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
            "NONEwithRSA",
            "MD2withRSA",
            "MD5withRSA",
            "SHA1withRSA",
            "SHA224withRSA",
            "SHA256withRSA",
            "SHA384withRSA",
            "SHA512withRSA",
            "SHA512/224withRSA",
            "SHA512/256withRSA",
            "SHA3-224withRSA",
            "SHA3-256withRSA",
            "SHA3-384withRSA",
            "SHA3-512withRSA",
            "RSASSA-PSS",
            "NONEwithDSA",
            "SHA1withDSA",
            "SHA224withDSA",
            "SHA256withDSA",
            "SHA384withDSA",
            "SHA512withDSA",
            "SHA3-224withDSA",
            "SHA3-256withDSA",
            "SHA3-384withDSA",
            "SHA3-512withDSA",
            "NONEwithECDSA",
            "SHA1withECDSA",
            "SHA224withECDSA",
            "SHA256withECDSA",
            "SHA384withECDSA",
            "SHA512withECDSA",
            "(ECDSA)",
            "SHA3-224withECDSA",
            "SHA3-256withECDSA",
            "SHA3-384withECDSA",
            "SHA3-512withECDSA",
            "NONEwithDSAinP1363Format",
            "SHA1withDSAinP1363Format",
            "SHA224withDSAinP1363Format",
            "SHA256withDSAinP1363Format",
            "SHA384withDSAinP1363Format",
            "SHA512withDSAinP1363Format",
            "SHA3-224withDSAinP1363Format",
            "SHA3-256withDSAinP1363Format",
            "SHA3-384withDSAinP1363Format",
            "SHA3-512withDSAinP1363Format",
            "NONEwithECDSAinP1363Format",
            "SHA1withECDSAinP1363Format",
            "SHA224withECDSAinP1363Format",
            "SHA256withECDSAinP1363Format",
            "SHA384withECDSAinP1363Format",
            "SHA512withECDSAinP1363Format",
            "SHA3-224withECDSAinP1363Format",
            "SHA3-256withECDSAinP1363Format",
            "SHA3-384withECDSAinP1363Format",
            "SHA3-512withECDSAinP1363Format",
            // <digest>with<encryption>; the document's examples
            "MD5withRSAandMGF1",
            "SHA1withECDSAinP1363Format"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "RSASSA-PSS", // MGF1 mask generation function and SHA-256 or SHA-384 hash algorithms
            "SHA1withDSA",
            "SHA256withDSA",
            "SHA256withECDSA", // secp256r1
            "SHA384withECDSA", // secp384r1
            "SHA1withRSA",
            "SHA256withRSA",
            "SHA384withRSA"
    );

    // ---------------------------------------------------------------------------------------------

    private static final byte[] MESSAGE = "Hello, World!".getBytes(StandardCharsets.US_ASCII);

    // the signer signs with the private key; the verifier verifies with the public key
    // returns the signature, after checking that it verifies and that a changed message does not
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
    @CsvSource({
            "SunRsaSign, 2048, SHA256withRSA",
            "SunRsaSign, 3072, SHA384withRSA",
            "BC,         2048, SHA256withRSA",
            "BC,         3072, SHA384withRSA"
    })
    @DisplayName("RSA (PKCS #1 v1.5), replaced by ML-DSA")
    @ParameterizedTest
    void RSA(final @Nullable String provider, final int keySize, final @Nullable String algorithm)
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
    @CsvSource({
            "SunRsaSign, 3072",
            "BC,         3072"
    })
    @DisplayName("RSASSA-PSS, replaced by ML-DSA")
    @ParameterizedTest
    void RSASSA_PSS(final @Nullable String provider, final int keySize)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var keyPairGenerator = KeyPairGenerator.getInstance("RSASSA-PSS", provider);
        keyPairGenerator.initialize(keySize);
        final var keyPair = keyPairGenerator.generateKeyPair();
        final var signature = Signature.getInstance("RSASSA-PSS", provider);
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
    @CsvSource({
            "SunEC, secp256r1, SHA256withECDSA",
            "SunEC, secp384r1, SHA384withECDSA",
            "BC,    secp256r1, SHA256withECDSA",
            "BC,    secp384r1, SHA384withECDSA"
    })
    @DisplayName("ECDSA, replaced by ML-DSA")
    @ParameterizedTest
    void ECDSA(final @Nullable String provider,
               final @Nullable String curve,
               final @Nullable String algorithm)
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
    @CsvSource({
            "SunEC, Ed25519,  64",
            "SunEC, Ed448,   114",
            "BC,    Ed25519,  64",
            "BC,    Ed448,   114"
    })
    @DisplayName("EdDSA, replaced by ML-DSA")
    @ParameterizedTest
    void EdDSA(final @Nullable String provider,
               final @Nullable String algorithm,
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
    @CsvSource({
            "SUN, 2048, SHA256withDSA"
    })
    @DisplayName("DSA, no longer approved for signing")
    @ParameterizedTest
    void DSA(final @Nullable String provider, final int keySize, final @Nullable String algorithm)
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
    @CsvSource({
            "SUN, ML-DSA-44, 2420",
            "SUN, ML-DSA-65, 3309",
            "SUN, ML-DSA-87, 4627",
            "BC,  ML-DSA-44, 2420",
            "BC,  ML-DSA-65, 3309",
            "BC,  ML-DSA-87, 4627"
    })
    @DisplayName("ML-DSA: sign and verify (FIPS 204 Table 2 sizes)")
    @ParameterizedTest
    // Table 2. Sizes (in bytes) of keys and signatures of ML-DSA
    @FIPS_204("https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=26")
    void ML_DSA(final @Nullable String provider,
                final @Nullable String parameterSet,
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
    @DisplayName("SLH-DSA: sign and verify with Bouncy Castle")
    @ParameterizedTest
    // Table 2. SLH-DSA parameter sets
    @FIPS_205("https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=53")
    void SLH_DSA(final @Nullable String provider,
                 final @Nullable String parameterSet,
                 final int signatureLength)
            throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(parameterSet, provider).generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var signed = signAndVerify(Signature.getInstance("SLH-DSA", provider), keyPair);
        // ------------------------------------------------------------------------------------ then
        assertEquals(signatureLength, signed.length);
    }

    /**
     * The JDK has no SLH-DSA: the SUN provider, which has ML-DSA and HSS/LMS, has no SLH-DSA.
     */
    @DisplayName("SLH-DSA: the JDK has none")
    @Test
    @FIPS_205
    void SLH_DSA_notInJdk() {
        // ------------------------------------------------------------------------------ when, then
        assertThrows(NoSuchAlgorithmException.class, () -> Signature.getInstance("SLH-DSA", "SUN"));
        assertThrows(NoSuchAlgorithmException.class,
                     () -> KeyPairGenerator.getInstance("SLH-DSA", "SUN"));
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

    /**
     * The JDK cannot generate HSS/LMS keys, so it cannot sign.
     */
    @DisplayName("HSS/LMS: the JDK cannot generate keys")
    @Test
    @SP_800_208
    void HSS_LMS_notGeneratedInJdk() {
        // ------------------------------------------------------------------------------ when, then
        assertThrows(NoSuchAlgorithmException.class,
                     () -> KeyPairGenerator.getInstance("HSS/LMS", "SUN"));
    }
}
