package com.github.jinahya.java_.security;

import lombok.extern.slf4j.*;
import org.junit.jupiter.api.*;

import java.security.*;
import java.util.*;
import java.util.function.*;

@Slf4j
class ProviderTest {

    static final List<Provider> PROVIDERS;

    static {
        final var list = new ArrayList<Provider>();
        list.add(Security.getProvider("SunJCE"));
        list.add(Security.getProvider("BC"));
        PROVIDERS = List.copyOf(list);
    }

    static void forEachProvider(final Consumer<? super Provider> consumer) {
        Objects.requireNonNull(consumer, "consumer is null");
        PROVIDERS.forEach(consumer);
    }

    // ---------------------------------------------------------------------------------------------
    @Test
    void __() {
        // ------------------------------------------------------------------------------ when, then
        forEachProvider(p -> {
            log.debug("provider: {}", p.getName());
        });
    }
}
