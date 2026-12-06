package com.github.jinahya.javax_.xml.crypto.dsig;

import java.util.List;

class XMLSignatureFactoryTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#xml-signature-xmlsignaturefactorykeyinfofactorytransformservice-mechanisms
    static final List<String> MECHANISMS = List.of(
            "DOM"
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#xml-signature-algorithms
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_MECHANISMS = List.of(
            "DOM"
    );
}
