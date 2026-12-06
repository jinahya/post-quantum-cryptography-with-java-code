package com.github.jinahya.javax_.crypto;

import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;

import javax.crypto.*;
import javax.crypto.interfaces.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;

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

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#keyagreement-algorithms
    static final List<String> ALGORITHMS = List.of(
            "DiffieHellman",
            "ECDH",
            "ECMQV",
            "XDH",
            "X25519",
            "X448"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "DiffieHellman",
            "ECDH", // secp256r1, secp384r1
            "X25519"
    );

    // ---------------------------------------------------------------------------------------------

    // SunJCE and SunEC are the JDK's; BC is registered by the launcher session listener
    private static byte[] agree(final String algorithm, final String provider, final KeyPair own,
                                final KeyPair other)
            throws GeneralSecurityException {
        final var keyAgreement = KeyAgreement.getInstance(algorithm, provider);
        keyAgreement.init(own.getPrivate());
        keyAgreement.doPhase(other.getPublic(), true);
        return keyAgreement.generateSecret();
    }

    // ---------------------------------------------------------------------------------------------
    private static final String ALGORITHM_DIFFIE_HELLMAN = "DiffieHellman";

    /**
     * Finite-field Diffie-Hellman. Both sides must use the same group (p, g).
     * <p>
     * The groupParams come from SunJCE's predefined groups. Given only a key size, Bouncy Castle
     * generates a new safe prime, which takes minutes for 3072 bits and more.
     */
    @CsvSource({
            "SunJCE, 2048",
            "SunJCE, 3072",
            "SunJCE, 4096",
            "BC,     2048",
            "BC,     3072",
            "BC,     4096"
    })
    @DisplayName("Diffie-Hellman, replaced by ML-KEM")
    @ParameterizedTest
    void DiffieHellman(final @Nullable String provider,
                       final int keySize) throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // The groupParams (p, g) always come from SunJCE, not from the provider under test.
        // A DH group needs a safe prime: p = 2q + 1 where both p and q are prime. Such primes are
        // rare (millions of candidates at 3072 bits), and each candidate needs a costly
        // primality test.
        // SunJCE ships the RFC 3526 groups for 2048, 3072, and 4096 bits, so it just picks one.
        // Bouncy Castle ships one for 2048 bits only; for 3072 and 4096 bits it searches for a new
        // safe prime, which takes minutes.
        // Taking the groupParams from SunJCE also gives the SunJCE and BC rows the same
        // groupParams.
        final var groupGenerator = KeyPairGenerator.getInstance(ALGORITHM_DIFFIE_HELLMAN, "SunJCE");
        groupGenerator.initialize(keySize);
        final var groupPair = groupGenerator.generateKeyPair();
        final var groupPublic = (DHPublicKey) groupPair.getPublic();
        final var groupParams = groupPublic.getParams();
        final var aliceGenerator = KeyPairGenerator.getInstance(ALGORITHM_DIFFIE_HELLMAN, provider);
        aliceGenerator.initialize(groupParams);
        final var alicePair = aliceGenerator.generateKeyPair();
        final var bobGenerator = KeyPairGenerator.getInstance(ALGORITHM_DIFFIE_HELLMAN, provider);
        bobGenerator.initialize(((DHPublicKey) alicePair.getPublic()).getParams());
        final var bobPair = bobGenerator.generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var aliceSecret = agree(ALGORITHM_DIFFIE_HELLMAN, provider, alicePair, bobPair);
        final var bobSecret = agree(ALGORITHM_DIFFIE_HELLMAN, provider, bobPair, alicePair);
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
    @CsvSource({
            "SunEC, secp256r1",
            "SunEC, secp384r1",
            "SunEC, secp521r1",
            "BC,    secp256r1",
            "BC,    secp384r1",
            "BC,    secp521r1"
    })
    @DisplayName("ECDH, replaced by ML-KEM")
    @ParameterizedTest
    void ECDH(final @Nullable String provider,
              final @Nullable String curve) throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var pairGenerator = KeyPairGenerator.getInstance(ALGORITHM_EC, provider);
        pairGenerator.initialize(new ECGenParameterSpec(curve));
        final var alicePair = pairGenerator.generateKeyPair();
        final var bobPair = pairGenerator.generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var aliceSecret = agree(ALGORITHM_ECDH, provider, alicePair, bobPair);
        final var bobSecret = agree(ALGORITHM_ECDH, provider, bobPair, alicePair);
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(aliceSecret, bobSecret);
    }

    /**
     * Diffie-Hellman over Curve25519 and Curve448 (RFC 7748). TLS 1.3's X25519MLKEM768 combines
     * X25519 with ML-KEM-768.
     */
    @CsvSource({
            "SunEC, X25519",
            "SunEC, X448",
            "BC,    X25519",
            "BC,    X448"
    })
    @DisplayName("XDH (X25519, X448), replaced by ML-KEM")
    @ParameterizedTest
    void XDH(final @Nullable String provider,
             final @Nullable String algorithm) throws GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        final var pairGenerator = KeyPairGenerator.getInstance(algorithm, provider);
        final var alicePair = pairGenerator.generateKeyPair();
        final var bobPair = pairGenerator.generateKeyPair();
        // ------------------------------------------------------------------------------------ when
        final var aliceSecret = agree(algorithm, provider, alicePair, bobPair);
        final var bobSecret = agree(algorithm, provider, bobPair, alicePair);
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(aliceSecret, bobSecret);
    }
}
