package com.github.jinahya.java_.security.cert;

import java.util.List;

class CertificateFactoryTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#certificatefactory-types
    static final List<String> TYPES = List.of(
            "X.509"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_TYPES = List.of(
            "X.509"
    );
}
