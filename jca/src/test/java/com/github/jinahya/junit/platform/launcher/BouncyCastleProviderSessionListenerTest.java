package com.github.jinahya.junit.platform.launcher;

import org.bouncycastle.jce.provider.*;
import org.junit.jupiter.api.*;

import java.security.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Checks that {@link BouncyCastleProviderSessionListener} has registered the Bouncy Castle
 * provider.
 */
class BouncyCastleProviderSessionListenerTest {

    /**
     * The provider named {@code "BC"} is Bouncy Castle's.
     */
    @DisplayName("Bouncy Castle is registered as \"BC\"")
    @Test
    void registered() {
        // ------------------------------------------------------------------------------------ when
        final var provider = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
        // ------------------------------------------------------------------------------------ then
        assertInstanceOf(BouncyCastleProvider.class, provider);
    }

    /**
     * Bouncy Castle is the last provider, so the JDK's providers keep their preference.
     */
    @DisplayName("Bouncy Castle comes after the JDK's providers")
    @Test
    void registeredLast() {
        // ------------------------------------------------------------------------------------ when
        final var providers = Security.getProviders();
        // ------------------------------------------------------------------------------------ then
        // the JDK's providers keep their preference
        assertEquals(BouncyCastleProvider.PROVIDER_NAME, providers[providers.length - 1].getName());
    }
}
