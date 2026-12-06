package com.github.jinahya.java_.security;

import java.util.List;

class KeyStoreTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#keystore-types
    static final List<String> TYPES = List.of(
            "jceks",
            "jks",
            "dks",
            "pkcs11",
            "pkcs12"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_TYPES = List.of(
            "PKCS12"
    );
}
