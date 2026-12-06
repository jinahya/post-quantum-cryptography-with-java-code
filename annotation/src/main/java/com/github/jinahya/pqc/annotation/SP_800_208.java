package com.github.jinahya.pqc.annotation;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks an element that follows NIST SP 800-208, Recommendation for Stateful Hash-Based Signature
 * Schemes (LMS/HSS, XMSS/XMSS^MT).
 *
 * @see <a href="https://csrc.nist.gov/pubs/sp/800/208/final">SP 800-208</a>
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD, ElementType.FIELD})
public @interface SP_800_208 {

    /**
     * A note, such as a link to the section or table the element relies on.
     *
     * @return the note; empty by default.
     */
    String value() default "";
}
