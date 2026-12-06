package com.github.jinahya.java_.security;

import java.util.List;

class AlgorithmParametersTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#algorithmparameters-algorithms
    static final List<String> ALGORITHMS = List.of(
            "AES",
            "Blowfish",
            "ChaCha20-Poly1305",
            "DES",
            "DESede",
            "DiffieHellman",
            "DSA",
            "EC",
            "GCM",
            "OAEP",
            // PBEWith<digest>And<encryption> / PBEWith<prf>And<encryption>; the document's examples
            "PBEWithMD5AndDES",
            "PBEWithHmacSHA256AndAES_128",
            "PBE",
            "PBES2",
            "RC2",
            "RSASSA-PSS"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "AES",
            "ChaCha20-Poly1305",
            "DiffieHellman",
            "DSA",
            "EC", // secp256r1, secp384r1
            "PBEWithHmacSHA256AndAES_128",
            "PBEWithHmacSHA256AndAES_256",
            "RSASSA-PSS" // MGF1 mask generation function and SHA-256 or SHA-384 hash algorithms
    );
}
