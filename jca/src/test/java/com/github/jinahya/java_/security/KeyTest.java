package com.github.jinahya.java_.security;

import java.util.List;

class KeyTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#key-encodings
    static final List<String> ENCODINGS = List.of(
            "PKCS#1",
            "PKCS#8",
            "RAW",
            "X.509"
    );
}
