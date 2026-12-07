package com.github.jinahya.java_.security;

import io.vavr.*;

import java.security.*;
import java.util.*;

/**
 * Utilities for tests that use {@link KeyPairGenerator}.
 *
 * @author Jin Kwon &lt;onacit_at_gmail.com&gt;
 */
public final class KeyPairGeneratorTestUtils {

    /**
     * Gets a {@link KeyPairGenerator} for the given algorithm from the given provider, applies the
     * given function to it, and returns the result.
     *
     * @param algorithm the name of the algorithm, such as {@code "ML-DSA"} or {@code "ML-DSA-65"}.
     * @param provider  the name of the provider, such as {@code "SUN"}.
     * @param function  the function to apply to the key pair generator; it may throw checked
     *                  exceptions.
     * @param <R>       the type of the result.
     * @return the result of the {@code function}.
     * @throws NoSuchAlgorithmException if the provider has no key pair generator for the
     *                                  algorithm.
     * @throws NoSuchProviderException  if no provider of the given name is registered.
     * @throws Throwable               whatever the {@code function} throws.
     * @see KeyPairGenerator#getInstance(String, String)
     */
    public static <R> R applyInstance(
            final String algorithm, final String provider,
            final CheckedFunction1<? super KeyPairGenerator, ? extends R> function)
            throws Throwable {
        Objects.requireNonNull(algorithm, "algorithm is null");
        Objects.requireNonNull(provider, "provider is null");
        Objects.requireNonNull(function, "function is null");
        final var instance = KeyPairGenerator.getInstance(algorithm, provider);
        return function.apply(instance);
    }

    /**
     * Throws an {@link AssertionError}; this class is not meant to be instantiated.
     */
    private KeyPairGeneratorTestUtils() {
        throw new AssertionError("instantiation is not allowed");
    }
}
