package com.github.jinahya.pqc;

import lombok.extern.slf4j.Slf4j;

import javax.crypto.KDF;
import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.crypto.spec.HKDFParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.util.List;
import java.util.Objects;

@Slf4j
class KeyDerivationTest {

    static final List<String> ALGORITHMS = List.of(
            "HKDF-SHA256",
            "HKDF-SHA384",
            "HKDF-SHA512"
    );

    static SecretKey derive(final String kdmAlgorithm,
                            final String kdmProvider,
                            final SecretKey sharedSecretKey,
                            final byte[] info)
            throws GeneralSecurityException {
        Objects.requireNonNull(kdmAlgorithm, "kdmAlgorithm is null");
        Objects.requireNonNull(kdmProvider, "kdmProvider is null");
        return KDF.getInstance(kdmAlgorithm, kdmProvider).deriveKey(
                "AES",
                HKDFParameterSpec.ofExtract().addIKM(sharedSecretKey).thenExpand(info, 32)
        );
    }

    private static SecretKey deriveKey(final SecretKey sharedSecretKey, final byte[] info)
            throws GeneralSecurityException {
        return KDF.getInstance("HKDF-SHA384").deriveKey(
                "AES",
                HKDFParameterSpec.ofExtract().addIKM(sharedSecretKey).thenExpand(info, 32)
        );
    }

    /**
     * Key establishment with each {@code ML-KEM} parameter set (FIPS 203), followed by key
     * derivation with {@code HKDF-SHA384} into an {@code AES-256} key. Only {@code ML-KEM-1024} is
     * CNSA 2.0.
     * <pre>
     * Alice                                   Bob
     * (ek, dk) = KeyGen()
     *              --- ek ------------------&gt;
     *                                         (K, c) = Encaps(ek)
     *              &lt;-------------------- c ---
     * K = Decaps(dk, c)
     * </pre>
     *
     * @throws GeneralSecurityException if a security error occurs.
     */
    static void main() throws GeneralSecurityException {
        final var info = "key establishment".getBytes(StandardCharsets.US_ASCII);
        for (final var algorithm : ALGORITHMS) {
            // Alice: generates a key pair; publishes the encapsulation key (ek), keeps the
            // decapsulation key (dk)
            final var keyPair = KeyPairGenerator.getInstance(algorithm).generateKeyPair();
            final var encapsulationKey = keyPair.getPublic();
            final var decapsulationKey = keyPair.getPrivate();
            // Bob: generates a shared secret key (K) and a ciphertext (c) with the encapsulation
            // key; sends the c
            // the sized name rejects keys of any other parameter set
            final var kem = KEM.getInstance(algorithm);
            final var encapsulated = kem.newEncapsulator(encapsulationKey).encapsulate();
            final var bobSharedSecretKey = encapsulated.key();
            final var ciphertext = encapsulated.encapsulation();
            // Alice: recovers the shared secret key (K) from the ciphertext (c) with the
            // decapsulation key
            final var aliceSharedSecretKey =
                    kem.newDecapsulator(decapsulationKey).decapsulate(ciphertext);
            // Both: derive an AES-256 key from the shared secret key; never use the K directly
            final var aliceDerivedKey = deriveKey(aliceSharedSecretKey, info);
            final var bobDerivedKey = deriveKey(bobSharedSecretKey, info);
//            log.info("{}: encapsulation key (ek): {}, {} bytes", algorithm,
//                    encapsulationKey.getAlgorithm(), encapsulationKey.getEncoded().length);
//            log.info("{}: ciphertext (c): {} bytes", algorithm, ciphertext.length);
//            log.info("{}: shared secret key (K): {} bytes, equal: {}", algorithm,
//                    bobSharedSecretKey.getEncoded().length,
//                    MessageDigest.isEqual(aliceSharedSecretKey.getEncoded(),
//                                          bobSharedSecretKey.getEncoded()));
//            log.info("{}: derived key: {}, {} bits, equal: {}", algorithm,
//                    aliceDerivedKey.getAlgorithm(),
//                    aliceDerivedKey.getEncoded().length * Byte.SIZE,
//                    MessageDigest.isEqual(aliceDerivedKey.getEncoded(),
//                                          bobDerivedKey.getEncoded()));
        }
    }
}