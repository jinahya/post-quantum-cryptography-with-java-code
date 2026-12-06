package com.github.jinahya.junit.platform.launcher;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.Security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * Checks that {@link BouncyCastleProviderSessionListener} has registered the Bouncy Castle
 * provider.
 */
class BouncyCastleProviderSessionListenerTest {

    @DisplayName("Bouncy Castle is registered as \"BC\"")
    @Test
    void registered() {
        // ------------------------------------------------------------------------------------ when
        final var provider = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
        // ------------------------------------------------------------------------------------ then
        assertInstanceOf(BouncyCastleProvider.class, provider);
    }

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
