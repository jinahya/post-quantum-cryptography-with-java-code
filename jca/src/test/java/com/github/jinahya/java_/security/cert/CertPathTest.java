package com.github.jinahya.java_.security.cert;

import java.util.List;

class CertPathTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#certpath-encodings
    static final List<String> ENCODINGS = List.of(
            "PKCS7",
            "PkiPath"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ENCODINGS = List.of(
            "PKCS7",
            "PkiPath"
    );
}
