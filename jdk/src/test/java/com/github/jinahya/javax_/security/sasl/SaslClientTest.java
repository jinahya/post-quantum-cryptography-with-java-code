package com.github.jinahya.javax_.security.sasl;

import java.util.List;

class SaslClientTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#saslclient-mechanisms
    static final List<String> MECHANISMS = List.of(
            "CRAM-MD5",
            "DIGEST-MD5",
            "EXTERNAL",
            "GSSAPI",
            "NTLM",
            "PLAIN"
    );
}
