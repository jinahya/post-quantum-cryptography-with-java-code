package com.github.jinahya.javax_.crypto;

import io.vavr.*;

import javax.crypto.*;
import java.security.*;
import java.util.*;

/**
 * Utilities for tests that use {@link KEM}.
 */
public final class KEMTestUtils {

    /**
     * Gets a {@link KEM} for the given algorithm from the given provider, applies the given
     * function to it, and returns the result.
     *
     * @param algorithm the name of the algorithm, such as {@code "ML-KEM"} or
     *                  {@code "ML-KEM-768"}.
     * @param provider  the name of the provider, such as {@code "SunJCE"}.
     * @param function  the function to apply to the KEM; it may throw checked exceptions.
     * @param <R>       the type of the result.
     * @return the result of the {@code function}.
     * @throws NoSuchAlgorithmException if the provider has no KEM for the algorithm.
     * @throws NoSuchProviderException  if no provider of the given name is registered.
     * @throws Throwable               whatever the {@code function} throws.
     * @see KEM#getInstance(String, String)
     */
    public static <R> R applyInstance(final String algorithm, final String provider,
                                      final CheckedFunction1<? super KEM, ? extends R> function)
            throws Throwable {
        Objects.requireNonNull(algorithm, "algorithm is null");
        Objects.requireNonNull(provider, "provider is null");
        Objects.requireNonNull(function, "function is null");
        final var instance = KEM.getInstance(algorithm, provider);
        return function.apply(instance);
    }

    /**
     * Throws an {@link AssertionError}; this class is not meant to be instantiated.
     */
    private KEMTestUtils() {
        throw new AssertionError("instantiation is not allowed");
    }
}
