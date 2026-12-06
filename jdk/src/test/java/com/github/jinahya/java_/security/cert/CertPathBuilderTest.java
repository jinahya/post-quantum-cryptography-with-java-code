package com.github.jinahya.java_.security.cert;

import java.util.List;

class CertPathBuilderTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#certpathbuilder-algorithms
    static final List<String> ALGORITHMS = List.of(
            "PKIX"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "PKIX"
    );
}
