package com.github.jinahya.java_.security;

import java.util.List;

class KeyFactoryTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#keyfactory-algorithms
    static final List<String> ALGORITHMS = List.of(
            "DiffieHellman",
            "DSA",
            "EC",
            "EdDSA",
            "Ed25519",
            "Ed448",
            "HSS/LMS",
            "ML-DSA",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
            "ML-KEM",
            "ML-KEM-512",
            "ML-KEM-768",
            "ML-KEM-1024",
            "RSA",
            "RSASSA-PSS",
            "XDH",
            "X25519",
            "X448"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "DiffieHellman",
            "DSA",
            "EC",
            "RSA",
            "RSASSA-PSS",
            "X25519"
    );
}
