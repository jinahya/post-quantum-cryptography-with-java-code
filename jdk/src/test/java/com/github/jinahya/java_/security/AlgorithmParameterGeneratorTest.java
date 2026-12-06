package com.github.jinahya.java_.security;

import java.util.List;

class AlgorithmParameterGeneratorTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#algorithmparametergenerator-algorithms
    static final List<String> ALGORITHMS = List.of(
            "DiffieHellman",
            "DSA"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#security-algorithm-implementation-requirements
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "DiffieHellman", // 1024, 2048
            "DSA" // 1024, 2048
    );
}
