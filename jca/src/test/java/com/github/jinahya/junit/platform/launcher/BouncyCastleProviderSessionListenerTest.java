package com.github.jinahya.junit.platform.launcher;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;

import java.security.Security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * Checks that {@link BouncyCastleProviderSessionListener} has registered the Bouncy Castle
 * provider.
 */
class BouncyCastleProviderSessionListenerTest {

    @Test
    void registered() {
        // ------------------------------------------------------------------------------------ when
        final var provider = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
        // ------------------------------------------------------------------------------------ then
        assertInstanceOf(BouncyCastleProvider.class, provider);
    }

    @Test
    void registeredLast() {
        // ------------------------------------------------------------------------------------ when
        final var providers = Security.getProviders();
        // ------------------------------------------------------------------------------------ then
        // the JDK's providers keep their preference
        assertEquals(BouncyCastleProvider.PROVIDER_NAME, providers[providers.length - 1].getName());
    }
}
