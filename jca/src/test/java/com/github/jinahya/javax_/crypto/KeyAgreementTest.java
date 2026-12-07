package com.github.jinahya.javax_.crypto;

import org.junit.jupiter.api.*;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;

import javax.crypto.*;
import javax.crypto.interfaces.*;
import java.security.*;
import java.security.spec.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Key agreement algorithms that ML-KEM (FIPS 203) replaces: finite-field Diffie-Hellman, ECDH, and
 * XDH.
 * <p>
 * Both sides do the same thing: each generates a key pair, sends the public key, and combines its
 * own private key with the other's public key. Shor's algorithm breaks all of these.
 * <pre>
 * Alice                                   Bob
 * (a, A) = KeyGen()                       (b, B) = KeyGen()
 *              --- A ------------------->
 *              &lt;------------------- B ---
 * Z = Agree(a, B)                         Z = Agree(b, A)
 * </pre>
 */
class KeyAgreementTest {

    // ---------------------------------------------------------------------------------------------

    /**
     * Combines the own private key with the other side's public key and returns the shared secret.
     * <p>
     * SunJCE and SunEC are the JDK's providers; BC is registered by the launcher session listener.
     */
    private static byte[] agree(final String algorithm, final String provider,
                                final KeyPair ownKeyPair, final KeyPair otherKeyPair)
            throws GeneralSecurityException {
        final var keyAgreement = KeyAgreement.getInstance(algorithm, provider);
        keyAgreement.init(ownKeyPair.getPrivate());
        keyAgreement.doPhase(otherKeyPair.getPublic(), true);
        return keyAgreement.generateSecret();
    }

    // ---------------------------------------------------------------------------------------------
    private static final String ALGORITHM_DIFFIE_HELLMAN = "DiffieHellman";

    /**
     * Finite-field Diffie-Hellman. Both sides must use the same group (p, g).
     * <p>
     * The group parameters come from SunJCE's predefined groups. Given only a key size, Bouncy
     * Castle generates a new safe prime, which takes minutes for 3072 bits and more.
     */
    @DisplayName("Diffie-Hellman, replaced by ML-KEM")
    @CsvSource({
            "SunJCE, 2048",
            "SunJCE, 3072",
            "SunJCE, 4096",
            "BC,     2048",
            "BC,     3072",
            "BC,     4096"
    })
    @ParameterizedTest
    void DiffieHellman(final String provider,
                       final int keySize) throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // The group parameters (p, g) always come from SunJCE, not from the provider under test.
        // A DH group needs a safe prime: p = 2q + 1 where both p and q are prime. Such primes are
        // rare (millions of candidates at 3072 bits), and each candidate needs a costly
        // primality test.
        // SunJCE ships the RFC 3526 groups for 2048, 3072, and 4096 bits, so it just picks one.
        // Bouncy Castle ships one for 2048 bits only; for 3072 and 4096 bits it searches for a new
        // safe prime, which takes minutes.
        // Taking the group parameters from SunJCE also gives the SunJCE and BC rows the same
        // group parameters.
        final var groupKeyPairGenerator =
                KeyPairGenerator.getInstance(ALGORITHM_DIFFIE_HELLMAN, "SunJCE");
        groupKeyPairGenerator.initialize(keySize);
        final var groupKeyPair = groupKeyPairGenerator.generateKeyPair();
        final var groupPublicKey = (DHPublicKey) groupKeyPair.getPublic();
        final var groupParameters = groupPublicKey.getParams();
        final var aliceKeyPairGenerator =
                KeyPairGenerator.getInstance(ALGORITHM_DIFFIE_HELLMAN, provider);
        aliceKeyPairGenerator.initialize(groupParameters);
        final var aliceKeyPair = aliceKeyPairGenerator.generateKeyPair();
        final var bobKeyPairGenerator =
                KeyPairGenerator.getInstance(ALGORITHM_DIFFIE_HELLMAN, provider);
        bobKeyPairGenerator.initialize(((DHPublicKey) aliceKeyPair.getPublic()).getParams());
        final var bobKeyPair = bobKeyPairGenerator.generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var aliceSecret = agree(ALGORITHM_DIFFIE_HELLMAN, provider, aliceKeyPair, bobKeyPair);
        final var bobSecret = agree(ALGORITHM_DIFFIE_HELLMAN, provider, bobKeyPair, aliceKeyPair);
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(aliceSecret, bobSecret);
    }

    // ---------------------------------------------------------------------------------------------
    private static final String ALGORITHM_EC = "EC";

    private static final String ALGORITHM_ECDH = "ECDH";

    /**
     * Elliptic Curve Diffie-Hellman over the NIST curves. CNSA 1.0 used ECDH with P-384
     * (secp384r1).
     */
    @DisplayName("ECDH, replaced by ML-KEM")
    @CsvSource({
            "SunEC, secp256r1",
            "SunEC, secp384r1",
            "SunEC, secp521r1",
            "BC,    secp256r1",
            "BC,    secp384r1",
            "BC,    secp521r1"
    })
    @ParameterizedTest
    void ECDH(final String provider,
              final String curve) throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var keyPairGenerator = KeyPairGenerator.getInstance(ALGORITHM_EC, provider);
        keyPairGenerator.initialize(new ECGenParameterSpec(curve));
        final var aliceKeyPair = keyPairGenerator.generateKeyPair();
        final var bobKeyPair = keyPairGenerator.generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var aliceSecret = agree(ALGORITHM_ECDH, provider, aliceKeyPair, bobKeyPair);
        final var bobSecret = agree(ALGORITHM_ECDH, provider, bobKeyPair, aliceKeyPair);
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(aliceSecret, bobSecret);
    }

    /**
     * Diffie-Hellman over Curve25519 and Curve448 (RFC 7748). TLS 1.3's X25519MLKEM768 combines
     * X25519 with ML-KEM-768.
     */
    @DisplayName("XDH (X25519, X448), replaced by ML-KEM")
    @CsvSource({
            "SunEC, X25519",
            "SunEC, X448",
            "BC,    X25519",
            "BC,    X448"
    })
    @ParameterizedTest
    void XDH(final String provider,
             final String algorithm) throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var keyPairGenerator = KeyPairGenerator.getInstance(algorithm, provider);
        final var aliceKeyPair = keyPairGenerator.generateKeyPair();
        final var bobKeyPair = keyPairGenerator.generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var aliceSecret = agree(algorithm, provider, aliceKeyPair, bobKeyPair);
        final var bobSecret = agree(algorithm, provider, bobKeyPair, aliceKeyPair);
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(aliceSecret, bobSecret);
    }
}
