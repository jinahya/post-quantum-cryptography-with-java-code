package com.github.jinahya.pqc.bc;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Signature;

import static org.junit.jupiter.api.Assertions.assertTrue;

class BcPqcSmokeTest {

    private static final Provider PROVIDER = new BouncyCastleProvider();

    @Test
    void mlKem() throws Exception {
        // ------------------------------------------------------------------------------ when, then
        KeyPairGenerator.getInstance("ML-KEM", PROVIDER).generateKeyPair();
    }

    @Test
    void mlDsa() throws Exception {
        // ------------------------------------------------------------------------------ when, then
        signAndVerify("ML-DSA");
    }

    @Test
    void slhDsa() throws Exception {
        // ------------------------------------------------------------------------------ when, then
        signAndVerify("SLH-DSA");
    }

    private static void signAndVerify(final String algorithm) throws Exception {
        final var keyPair = KeyPairGenerator.getInstance(algorithm, PROVIDER).generateKeyPair();
        final var message = "hello, world".getBytes(StandardCharsets.US_ASCII);
        final var signer = Signature.getInstance(algorithm, PROVIDER);
        signer.initSign(keyPair.getPrivate());
        signer.update(message);
        final var signature = signer.sign();
        final var verifier = Signature.getInstance(algorithm, PROVIDER);
        verifier.initVerify(keyPair.getPublic());
        verifier.update(message);
        assertTrue(verifier.verify(signature));
    }
}
