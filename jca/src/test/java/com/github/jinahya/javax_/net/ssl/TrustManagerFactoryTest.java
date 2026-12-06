package com.github.jinahya.javax_.net.ssl;

import java.util.List;

class TrustManagerFactoryTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#trustmanagerfactory-algorithms
    static final List<String> ALGORITHMS = List.of(
            "PKIX"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "PKIX"
    );
}
