package com.github.jinahya.java_.security.spec;

import java.util.List;

class NamedParameterSpecTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#namedparameterspec
    static final List<String> NAMES = List.of(
            "Ed25519",
            "Ed448",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
            "ML-KEM-512",
            "ML-KEM-768",
            "ML-KEM-1024",
            "X25519",
            "X448"
    );
}
