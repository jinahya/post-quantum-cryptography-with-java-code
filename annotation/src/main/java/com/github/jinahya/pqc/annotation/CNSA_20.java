package com.github.jinahya.pqc.annotation;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks an element that is an algorithm, or a parameter set, of NSA's Commercial National Security
 * Algorithm Suite 2.0 (CNSA 2.0).
 *
 * @see <a
 * href="https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF">
 * Announcing the Commercial National Security Algorithm Suite 2.0</a>
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD, ElementType.FIELD})
public @interface CNSA_20 {

    /**
     * A note, such as a link to the section or table the element relies on.
     *
     * @return the note; empty by default.
     */
    String value() default "";
}
