package com.github.jinahya.java_.security;

import java.util.List;

class MessageDigestTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#messagedigest-algorithms
    static final List<String> ALGORITHMS = List.of(
            "MD2",
            "MD5",
            "SHA-1",
            "SHA-224",
            "SHA-256",
            "SHA-384",
            "SHA-512",
            "SHA-512/224",
            "SHA-512/256",
            "SHA3-224",
            "SHA3-256",
            "SHA3-384",
            "SHA3-512",
            "SHAKE128-256",
            "SHAKE256-512"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "SHA-1",
            "SHA-256",
            "SHA-384"
    );
}
