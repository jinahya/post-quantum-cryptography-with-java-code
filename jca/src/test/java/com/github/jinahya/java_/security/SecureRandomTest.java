package com.github.jinahya.java_.security;

import java.util.List;

class SecureRandomTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#securerandom-number-generation-algorithms
    static final List<String> ALGORITHMS = List.of(
            "NativePRNG",
            "NativePRNGBlocking",
            "NativePRNGNonBlocking",
            "PKCS11",
            "DRBG",
            "SHA1PRNG",
            "Windows-PRNG"
    );
}
