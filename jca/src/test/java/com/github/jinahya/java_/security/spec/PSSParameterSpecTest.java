package com.github.jinahya.java_.security.spec;

import java.util.List;

class PSSParameterSpecTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#pssparameterspec
    static final List<String> HASH_ALGORITHMS = List.of(
            "SHA-1",
            "SHA-224",
            "SHA-256",
            "SHA-384",
            "SHA-512",
            "SHA-512/224",
            "SHA-512/256"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#pssparameterspec
    static final List<String> MGF_ALGORITHMS = List.of(
            "MGF1"
    );
}
