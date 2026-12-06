package com.github.jinahya.javax_.crypto;

import java.util.List;

class KeyGeneratorTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#keygenerator-algorithms
    static final List<String> ALGORITHMS = List.of(
            "AES",
            "ARCFOUR",
            "Blowfish",
            "ChaCha20",
            "DES",
            "DESede",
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
            "RC2"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "AES", // 128, 256
            "ChaCha20",
            "HmacSHA1",
            "HmacSHA256"
    );
}
