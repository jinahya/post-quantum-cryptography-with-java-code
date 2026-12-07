package com.github.jinahya.junit.platform.launcher;

import org.bouncycastle.jce.provider.*;
import org.junit.platform.launcher.*;

import java.security.*;

/**
 * Registers the Bouncy Castle provider once before any test runs, and removes it after all tests
 * have run.
 * <p>
 * Registered in {@code META-INF/services/org.junit.platform.launcher.LauncherSessionListener}, so
 * it applies to every run: Maven Surefire, the IDE, and a single class with {@code -Dtest=...}.
 */
public class BouncyCastleProviderSessionListener implements LauncherSessionListener {

    /**
     * Adds the Bouncy Castle provider at the end of the provider list.
     */
    @Override
    public void launcherSessionOpened(final LauncherSession session) {
        // appended at the end; the JDK's providers keep their preference
        Security.addProvider(new BouncyCastleProvider());
    }

    /**
     * Removes the Bouncy Castle provider.
     */
    @Override
    public void launcherSessionClosed(final LauncherSession session) {
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
    }
}
