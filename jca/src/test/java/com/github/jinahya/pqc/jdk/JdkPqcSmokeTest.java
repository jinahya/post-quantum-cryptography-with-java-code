package com.github.jinahya.pqc.jdk;

import org.junit.jupiter.api.Test;

import javax.crypto.KEM;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.Signature;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JdkPqcSmokeTest {

    @Test
    void mlKem() throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance("ML-KEM").generateKeyPair();
        final var kem = KEM.getInstance("ML-KEM");
        // ------------------------------------------------------------------------------------ when
        final var encapsulated = kem.newEncapsulator(keyPair.getPublic()).encapsulate();
        final var key = kem.newDecapsulator(keyPair.getPrivate())
                .decapsulate(encapsulated.encapsulation());
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(), key.getEncoded());
    }

    @Test
    void mlDsa() throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance("ML-DSA").generateKeyPair();
        final var message = "hello, world".getBytes(StandardCharsets.US_ASCII);
        // ------------------------------------------------------------------------------------ when
        final var signer = Signature.getInstance("ML-DSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(message);
        final var signature = signer.sign();
        final var verifier = Signature.getInstance("ML-DSA");
        verifier.initVerify(keyPair.getPublic());
        verifier.update(message);
        final var verified = verifier.verify(signature);
        // ------------------------------------------------------------------------------------ then
        assertTrue(verified);
    }
}
