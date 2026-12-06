package com.github.jinahya.javax_.xml.crypto.dsig;

import java.util.List;

class TransformServiceTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#xml-signature-transform-transformservice-algorithms
    static final List<String> ALGORITHMS = List.of(
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315", // CanonicalizationMethod.INCLUSIVE
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments", // CanonicalizationMethod.INCLUSIVE_WITH_COMMENTS
            "http://www.w3.org/2001/10/xml-exc-c14n#", // CanonicalizationMethod.EXCLUSIVE
            "http://www.w3.org/2001/10/xml-exc-c14n#WithComments", // CanonicalizationMethod.EXCLUSIVE_WITH_COMMENTS
            "http://www.w3.org/2006/12/xml-c14n11", // CanonicalizationMethod.INCLUSIVE_11
            "http://www.w3.org/2006/12/xml-c14n11#WithComments", // CanonicalizationMethod.INCLUSIVE_11_WITH_COMMENTS
            "http://www.w3.org/2000/09/xmldsig#base64", // Transform.BASE64
            "http://www.w3.org/2000/09/xmldsig#enveloped-signature", // Transform.ENVELOPED
            "http://www.w3.org/TR/1999/REC-xpath-19991116", // Transform.XPATH
            "http://www.w3.org/2002/06/xmldsig-filter2", // Transform.XPATH2
            "http://www.w3.org/TR/1999/REC-xslt-19991116" // Transform.XSLT
    );

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#xml-signature-algorithms
    // every implementation of the Java SE Platform must support these
    static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "http://www.w3.org/2001/10/xml-exc-c14n#", // CanonicalizationMethod.EXCLUSIVE
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315", // CanonicalizationMethod.INCLUSIVE
            "http://www.w3.org/2000/09/xmldsig#base64", // Transform.BASE64
            "http://www.w3.org/2000/09/xmldsig#enveloped-signature" // Transform.ENVELOPED
    );
}
