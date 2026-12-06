package com.github.jinahya.javax_.crypto;

import java.util.*;

class SecretKeyTest {

    public static final String ALGORITHM_AES = "AES";

    public static final int BLOCK_SIZE_AES = 128;

    public static final int BLOCK_BYTES_AES = BLOCK_SIZE_AES >> 3;

    public static final int KEY_SIZE_AES_256 = 256;

    public static final int KEY_BYTES_AES_256 = KEY_SIZE_AES_256 >> 3;

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#secretkey-algorithms
    // the names returned by Key.getAlgorithm(), in document order
    static final List<String> ALGORITHMS = List.of(
            ALGORITHM_AES,
            "ARCFOUR",
            "Blowfish",
            "ChaCha20",
            "DES",
            "DESede",
            "Generic",
            // PBEWith<digest>And<encryption> / PBEWith<prf>And<encryption>; the document's examples
            "PBEWithMD5AndDES",
            "PBEWithHmacSHA256AndAES",
            // PBKDF2With<prf>; the document's example
            "PBKDF2WithHmacSHA256",
            "RC2"
    );
}
