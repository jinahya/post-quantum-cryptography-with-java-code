package com.github.jinahya.javax_.net.ssl;

import java.util.List;

class SSLContextTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#sslcontext-algorithms
    static final List<String> ALGORITHMS = List.of(
            "SSL",
            "SSLv2",
            "SSLv3",
            "TLS",
            "TLSv1",
            "TLSv1.1",
            "TLSv1.2",
            "TLSv1.3",
            "DTLS",
            "DTLSv1.0",
            "DTLSv1.2"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "TLSv1.2",
            "TLSv1.3"
    );
}
