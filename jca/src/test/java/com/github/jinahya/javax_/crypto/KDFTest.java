package com.github.jinahya.javax_.crypto;

import java.util.List;

class KDFTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#kdf-algorithms
    static final List<String> ALGORITHMS = List.of(
            "HKDF-SHA256",
            "HKDF-SHA384",
            "HKDF-SHA512"
    );
}
