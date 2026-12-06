package com.github.jinahya.java_.security;

import java.util.List;

class AsymmetricKeyTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#asymmetrickey-algorithms
    static final List<String> ALGORITHMS = List.of(
            "DH",
            "DSA",
            "EC",
            "EdDSA",
            "HSS/LMS",
            "ML-DSA",
            "ML-KEM",
            "RSA",
            "RSASSA-PSS",
            "XDH"
    );
}
