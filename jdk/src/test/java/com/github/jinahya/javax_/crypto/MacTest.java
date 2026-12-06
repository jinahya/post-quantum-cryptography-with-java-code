package com.github.jinahya.javax_.crypto;

import java.util.List;

class MacTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#mac-algorithms
    static final List<String> ALGORITHMS = List.of(
            "HmacMD5",
            "HmacSHA1",
            "HmacSHA224",
            "HmacSHA256",
            "HmacSHA384",
            "HmacSHA512",
            "HmacSHA512/224",
            "HmacSHA512/256",
            "HmacSHA3-224",
            "HmacSHA3-256",
            "HmacSHA3-384",
            "HmacSHA3-512",
            // PBEWith<mac>; the document's example
            "PBEWithHmacSHA256",
            "HmacPBESHA1",
            "HmacPBESHA224",
            "HmacPBESHA256",
            "HmacPBESHA384",
            "HmacPBESHA512",
            "HmacPBESHA512/224",
            "HmacPBESHA512/256"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "HmacSHA1",
            "HmacSHA256",
            "PBEWithHmacSHA256"
    );
}
