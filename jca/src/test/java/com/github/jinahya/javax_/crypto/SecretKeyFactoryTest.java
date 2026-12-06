package com.github.jinahya.javax_.crypto;

import java.util.List;

class SecretKeyFactoryTest {

    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "PBEWithHmacSHA256AndAES_128",
            "PBEWithHmacSHA256AndAES_256",
            "PBKDF2WithHmacSHA256"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#secretkeyfactory-algorithms
    // in document order
    static final List<String> ALGORITHMS = List.of(
            "AES",
            "ARCFOUR",
            "ChaCha20",
            "DES",
            "DESede",
            "Generic",
            // PBEWith<digest>And<encryption> / PBEWith<prf>And<encryption>; the document's examples
            "PBEWithMD5AndDES",
            "PBEWithHmacSHA256AndAES_128",
            // PBKDF2With<prf>; the document's example
            "PBKDF2WithHmacSHA256"
    );
}
