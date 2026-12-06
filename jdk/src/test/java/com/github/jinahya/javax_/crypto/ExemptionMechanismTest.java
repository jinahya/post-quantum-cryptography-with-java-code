package com.github.jinahya.javax_.crypto;

import java.util.List;

class ExemptionMechanismTest {

    // https://docs.oracle.com/en/java/javase/27/docs/specs/security/standard-names.html#exemption-mechanisms
    static final List<String> ALGORITHMS = List.of(
            "KeyEscrow",
            "KeyRecovery",
            "KeyWeakening"
    );
}
