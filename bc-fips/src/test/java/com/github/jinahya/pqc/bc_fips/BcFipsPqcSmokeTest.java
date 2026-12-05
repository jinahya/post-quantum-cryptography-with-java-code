package com.github.jinahya.pqc.bc_fips;

import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;

import static org.junit.jupiter.api.Assertions.assertTrue;

class BcFipsPqcSmokeTest {

    private static Provider PQC;

    @BeforeAll
    static void installProviders() throws Exception {
        // the non-certified PQC provider works on top of the BCFIPS provider
        Security.addProvider(new BouncyCastleFipsProvider());
        // BC-FJA has no implicit default SecureRandom; use the BCFIPS DRBG
        CryptoServicesRegistrar.setSecureRandom(SecureRandom.getInstance("DEFAULT", "BCFIPS"));
        PQC = new BouncyCastlePQCProvider();
    }

    @Test
    void mlKem() throws Exception {
        KeyPairGenerator.getInstance("ML-KEM", PQC).generateKeyPair();
    }

    @Test
    void mlDsa() throws Exception {
        signAndVerify("ML-DSA");
    }

    @Test
    void slhDsa() throws Exception {
        signAndVerify("SLH-DSA");
    }

    private static void signAndVerify(final String algorithm) throws Exception {
        final var keyPair = KeyPairGenerator.getInstance(algorithm, PQC).generateKeyPair();
        final var message = "hello, world".getBytes(StandardCharsets.US_ASCII);
        final var signer = Signature.getInstance(algorithm, PQC);
        signer.initSign(keyPair.getPrivate());
        signer.update(message);
        final var signature = signer.sign();
        final var verifier = Signature.getInstance(algorithm, PQC);
        verifier.initVerify(keyPair.getPublic());
        verifier.update(message);
        assertTrue(verifier.verify(signature));
    }
}
