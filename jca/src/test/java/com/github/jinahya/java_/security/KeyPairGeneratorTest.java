package com.github.jinahya.java_.security;

import org.junit.jupiter.api.*;

import java.security.*;
import java.util.*;

public class KeyPairGeneratorTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#keypairgenerator-algorithms
    static final List<String> ALGORITHMS = List.of(
            "DiffieHellman",
            "DSA",
            "RSA",
            "RSASSA-PSS",
            "EC",
            "EdDSA",
            "Ed25519",
            "Ed448",
            "ML-DSA",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
            "ML-KEM",
            "ML-KEM-512",
            "ML-KEM-768",
            "ML-KEM-1024",
            "XDH",
            "X25519",
            "X448"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "DiffieHellman", // 1024, 2048, 3072, 4096
            "DSA", // 1024, 2048
            "EC", // secp256r1, secp384r1
            "RSA", // 1024, 2048, 3072, 4096
            "RSASSA-PSS", // 2048, 3072, 4096
            "X25519"
    );

    public static KeyPairGenerator keyPairGenerator(final String algorithm, final Provider provider)
            throws GeneralSecurityException {
        Objects.requireNonNull(algorithm, "algorithm is null");
        return provider == null
               ? KeyPairGenerator.getInstance(algorithm)
               : KeyPairGenerator.getInstance(algorithm, provider);
    }

    public static KeyPairGenerator keyPairGenerator(final String algorithm, final String provider)
            throws GeneralSecurityException {
        Objects.requireNonNull(algorithm, "algorithm is null");
        Objects.requireNonNull(provider, "provider is null");
        return KeyPairGenerator.getInstance(algorithm, provider);
    }

    // ---------------------------------------------------------------------------------------------
    @Test
    void __() {
        // ------------------------------------------------------------------------------ when, then
    }
}
