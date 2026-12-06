package com.github.jinahya.org_.bouncycastle.pqc.crypto.lms;

import com.github.jinahya.pqc.annotation.SP800208;
import org.bouncycastle.pqc.crypto.lms.HSSKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.lms.HSSKeyPairGenerator;
import org.bouncycastle.pqc.crypto.lms.HSSPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.lms.HSSSigner;
import org.bouncycastle.pqc.crypto.lms.LMOtsParameters;
import org.bouncycastle.pqc.crypto.lms.LMSParameters;
import org.bouncycastle.pqc.crypto.lms.LMSigParameters;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * HSS/LMS with Bouncy Castle's own (lightweight) API, without the JCA.
 * <p>
 * HSS/LMS is stateful: every signature uses up one one-time key, so the private key changes with each
 * signing.
 */
class HSSTest {

    private static final byte[] MESSAGE = "hello, world".getBytes(StandardCharsets.US_ASCII);

    /**
     * Signs with an HSS key of the given number of levels; a single level is plain LMS.
     */
    @ValueSource(ints = {1, 2})
    @ParameterizedTest
    @SP800208
    void HSS(final int levels) {
        // given
        // each level: a tree of height 5 (32 one-time keys), SHA-256, Winternitz parameter 8
        final var lmsParameters = Collections.nCopies(
                levels,
                new LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w8)
        ).toArray(LMSParameters[]::new);
        final var keyPairGenerator = new HSSKeyPairGenerator();
        keyPairGenerator.init(new HSSKeyGenerationParameters(lmsParameters, new SecureRandom()));
        final var keyPair = keyPairGenerator.generateKeyPair();
        final var privateKey = (HSSPrivateKeyParameters) keyPair.getPrivate();
        final var usagesBefore = privateKey.getUsagesRemaining();

        // when
        final var signer = new HSSSigner();
        signer.init(true, privateKey);
        final var signature = signer.generateSignature(MESSAGE);

        // then
        // 32 one-time keys per level; signing used up one
        assertEquals(1L << (5 * levels), usagesBefore);
        assertEquals(usagesBefore - 1, privateKey.getUsagesRemaining());
        final var verifier = new HSSSigner();
        verifier.init(false, keyPair.getPublic());
        assertTrue(verifier.verifySignature(MESSAGE, signature));
        // a one-bit change in the message fails the verification
        final var changed = MESSAGE.clone();
        changed[0] ^= 1;
        assertFalse(verifier.verifySignature(changed, signature));
    }
}
