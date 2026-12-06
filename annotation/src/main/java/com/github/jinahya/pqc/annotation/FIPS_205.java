package com.github.jinahya.pqc.annotation;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks an element that follows FIPS 205, Stateless Hash-Based Digital Signature Standard
 * (SLH-DSA).
 *
 * @see <a href="https://csrc.nist.gov/pubs/fips/205/final">FIPS 205</a>
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD, ElementType.FIELD})
public @interface FIPS_205 {

    /**
     * A note, such as a link to the section or table the element relies on.
     *
     * @return the note; empty by default.
     */
    String value() default "";
}
