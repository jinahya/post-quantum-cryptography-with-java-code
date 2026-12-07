package com.github.jinahya.org_.bouncycastle.pqc.crypto.lms;

import com.github.jinahya.pqc.annotation.*;
import org.bouncycastle.jce.provider.*;
import org.bouncycastle.pqc.crypto.lms.*;
import org.bouncycastle.pqc.crypto.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;

import java.io.*;
import java.nio.charset.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * HSS/LMS between Bouncy Castle's own (lightweight) API and the JCA. The two sides exchange only
 * the public key, as X.509 bytes, and the signature.
 */
class HSSJcaInteropTest {

    @SP_800_208
    private static final String ALGORITHM_HSS_LMS = "HSS/LMS";

    @SP_800_208
    private static final String ALGORITHM_LMS = "LMS";

    private static final byte[] MESSAGE = "hello, world".getBytes(StandardCharsets.US_ASCII);

    /**
     * The lightweight API signs with an HSS key of the given number of levels; the JDK, which can
     * only verify HSS/LMS, verifies.
     */
    @SP_800_208
    @DisplayName("HSS/LMS: the JCA verifies what the lightweight API signs")
    @ValueSource(ints = {1, 2})
    @ParameterizedTest
    void HSS_lightweightToJca(final int levels) throws IOException, GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // signer (lightweight): generates a key pair; signs
        final var lmsParameters = Collections.nCopies(
                levels,
                new LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w8)
        ).toArray(LMSParameters[]::new);
        final var keyPairGenerator = new HSSKeyPairGenerator();
        keyPairGenerator.init(new HSSKeyGenerationParameters(lmsParameters, new SecureRandom()));
        final var keyPair = keyPairGenerator.generateKeyPair();
        final var signer = new HSSSigner();
        signer.init(true, keyPair.getPrivate());
        final var signed = signer.generateSignature(MESSAGE);
        final var encodedPublicKey = SubjectPublicKeyInfoFactory
                .createSubjectPublicKeyInfo(keyPair.getPublic())
                .getEncoded();
        // ------------------------------------------------------------------------------------ when
        // verifier (JDK): reads the public key; verifies
        final var publicKey = KeyFactory.getInstance(ALGORITHM_HSS_LMS, "SUN")
                .generatePublic(new X509EncodedKeySpec(encodedPublicKey));
        final var verifier = Signature.getInstance(ALGORITHM_HSS_LMS, "SUN");
        verifier.initVerify(publicKey);
        verifier.update(MESSAGE);
        final var verified = verifier.verify(signed);
        // ------------------------------------------------------------------------------------ then
        assertTrue(verified);
    }

    /**
     * Bouncy Castle's JCA provider signs; the lightweight API verifies. The JDK cannot sign.
     */
    @SP_800_208
    @DisplayName("HSS/LMS: the lightweight API verifies what the JCA signs")
    @Test
    void HSS_jcaToLightweight() throws IOException, GeneralSecurityException {
        // ----------------------------------------------------------------------------------- given
        // signer (JCA): generates a key pair with the default parameters; signs
        final var provider = new BouncyCastleProvider();
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM_LMS, provider).generateKeyPair();
        final var signer = Signature.getInstance(ALGORITHM_LMS, provider);
        signer.initSign(keyPair.getPrivate());
        signer.update(MESSAGE);
        final var signed = signer.sign();
        final var encodedPublicKey = keyPair.getPublic().getEncoded();
        // ------------------------------------------------------------------------------------ when
        // verifier (lightweight): reads the public key; verifies
        final var verifier = new HSSSigner();
        verifier.init(false, PublicKeyFactory.createKey(encodedPublicKey));
        final var verified = verifier.verifySignature(MESSAGE, signed);
        // ------------------------------------------------------------------------------------ then
        assertTrue(verified);
    }
}
