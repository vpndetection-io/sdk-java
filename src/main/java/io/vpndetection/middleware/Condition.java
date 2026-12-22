package io.vpndetection.middleware;

import io.vpndetection.Result;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Deciding whether an answer is worth blocking.
 *
 * <p>A condition is written in the shape of a served answer and keyed by the same names the API
 * uses, so what you write here reads like what you get back:
 *
 * <pre>{@code
 * Map.of("is_vpn", true)
 * Map.of("is_vpn", true, "vpn", Map.of("provider", "nordvpn"))
 * Map.of("is_resproxy", true, "resproxy", Map.of("hits", Bound.gte(5)))
 * Map.of("vpn", Map.of("confidence", List.of("high", "medium")))
 * }</pre>
 *
 * <p>A value may be a scalar (equality, strings without regard to case), a {@link Collection}
 * meaning any-of, a {@link Bound} comparing a number, or a nested condition. Against a member the
 * answer holds as a list ({@code web}'s rows, {@code pubproxy.protocols}, {@code bot.agents}) a
 * value matches when any one element matches it, so {@code Map.of("web", Map.of("port", 443))}
 * needs a row on port 443, and every member of a nested condition has to match that same row. A
 * member set to {@code false} or {@code null} is ignored entirely - a condition states the positive
 * signals you act on, so there is no way to write "block when this is false", which would otherwise
 * read as blocking everybody.
 */
public final class Condition {
    private Condition() {}

    /** Whether an answer satisfies the condition, and should therefore be blocked. */
    public static boolean matches(List<Map<String, Object>> conditions, Result result) {
        Map<String, Object> served = Served.of(result);
        for (Map<String, Object> one : conditions) {
            if (matchesObject(one, served)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The members inside an object every plan answers that a plan may leave out, by the object's
     * name: the AS's {@code type}, a paid plan's, which the free plan's {@code asn} lacks. The answer
     * reads one as null, and a lookup refuses a {@code null} sent on the wire, so null here is a
     * member the wire left out.
     */
    private static final Map<String, Set<String>> PLAN_MEMBERS = Map.of("asn", Set.of("type"));

    /**
     * The members a condition names that this answer did not carry: a top-level member by its name
     * ({@code is_hosting} among them, for a free key's answer), and a member
     * inside {@code asn} that the free plan leaves out by its path ({@code asn.type}).
     *
     * <p>A field your plan does not include is absent rather than false, so a condition naming one
     * can never match and the block would silently never fire. Gating is per top-level member,
     * which is why only the first path segment is checked: a detail object present but empty is a
     * real answer meaning the flag is false, not a plan gap. The exception is the few members a
     * plan may leave out of an object every plan answers ({@link #PLAN_MEMBERS}), named by path. A
     * number, a string or a flag holds no members, so a nested condition inside one can never match,
     * and each of its terms is reported by its path too.
     *
     * <p>A bogon's answer reports nothing missing: it is synthesized in the widest shape, so every
     * member is present but a user agent's verdict, which the API answers for a bogon and the client
     * does not, and which no plan gap explains.
     */
    public static List<String> missingMembers(List<Map<String, Object>> conditions, Result result) {
        if (result.isBogon()) {
            return List.of();
        }
        Map<String, Object> served = Served.of(result);
        List<String> missing = new ArrayList<>();
        for (Map<String, Object> one : conditions) {
            for (Map.Entry<String, Object> entry : one.entrySet()) {
                if (constraintCount(entry.getValue()) == 0 || missing.contains(entry.getKey())) {
                    continue;
                }
                if (!served.containsKey(entry.getKey())) {
                    missing.add(entry.getKey());
                    continue;
                }
                for (String member : PLAN_MEMBERS.getOrDefault(entry.getKey(), Set.of())) {
                    String path = entry.getKey() + "." + member;
                    if (!missing.contains(path) && names(entry.getValue(), member)
                            && served.get(entry.getKey()) instanceof Map<?, ?> object
                            && object.get(member) == null) {
                        missing.add(path);
                    }
                }
                collectInsideScalars(entry.getValue(), served.get(entry.getKey()), entry.getKey(), missing);
            }
        }
        return missing;
    }

    // Each term of a nested condition written inside a number, a string or a flag, by its path. An
    // object is descended for the members it holds; one it lacks is no plan gap, and a list's
    // elements differ, so neither is reported.
    private static void collectInsideScalars(Object want, Object got, String path, List<String> missing) {
        if (!(want instanceof Map<?, ?> nested) || got == null || got instanceof List<?>) {
            return;
        }
        for (Map.Entry<?, ?> entry : nested.entrySet()) {
            String inside = path + "." + entry.getKey();
            if (constraintCount(entry.getValue()) == 0) {
                continue;
            }
            if (got instanceof Map<?, ?> object) {
                collectInsideScalars(entry.getValue(), object.get(entry.getKey()), inside, missing);
            } else if (!missing.contains(inside)) {
                missing.add(inside);
            }
        }
    }

    // Whether a nested condition constrains `member`, directly or inside an any-of.
    private static boolean names(Object condition, String member) {
        if (condition instanceof Map<?, ?> map) {
            return constraintCount(map.get(member)) > 0;
        }
        if (condition instanceof Collection<?> anyOf) {
            for (Object entry : anyOf) {
                if (names(entry, member)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Refuse a condition that constrains nothing, holds a {@link Bound} with a NaN limit, or writes a
     * bound as a plain map.
     *
     * <p>Ignoring {@code false} means {@code {"is_vpn": false}} and an empty map have no terms left
     * to satisfy, so they would match every answer and block all traffic. Nobody writes that on
     * purpose, and failing when the middleware is built beats discovering it in production.
     *
     * <p>Every comparison with NaN is false, so a NaN limit made a bound hold for every answer
     * carrying the member, or for none. A map such as {@code {"gte": 5}} reads as a nested condition
     * on a member named {@code gte}, which no answer holds, so it never matched: write it as {@code
     * Bound.gte(5)}. Both refusals name the member's path.
     */
    public static void validate(List<Map<String, Object>> conditions) {
        if (conditions == null) {
            return;
        }
        for (Map<String, Object> one : conditions) {
            if (constraintCount(one) == 0) {
                throw new IllegalArgumentException(
                        "vpndetection: block condition " + one + " constrains nothing, which would "
                                + "block every request; a member set to false or null is ignored, "
                                + "so state the positive signals you act on");
            }
            refuseUnusableBounds(one, "");
        }
    }

    private static void refuseUnusableBounds(Object condition, String path) {
        if (condition instanceof Bound bound) {
            String side = bound.nanSide();
            if (side != null) {
                throw new IllegalArgumentException(
                        "vpndetection: block condition " + path + " has a bound whose " + side
                                + " limit is NaN, which no answer can be compared with");
            }
        } else if (condition instanceof Map<?, ?> map) {
            // The condition itself is at no path, and its keys are members rather than a bound.
            if (!path.isEmpty() && isPlainBound(map)) {
                throw new IllegalArgumentException(
                        "vpndetection: block condition " + path + " has a bound written as a plain map, "
                                + map + ", which no answer can match; build it with Bound, as in "
                                + "Bound.gte(5)");
            }
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                refuseUnusableBounds(entry.getValue(), path.isEmpty() ? String.valueOf(entry.getKey())
                        : path + "." + entry.getKey());
            }
        } else if (condition instanceof Collection<?> anyOf) {
            for (Object entry : anyOf) {
                refuseUnusableBounds(entry, path);
            }
        }
    }

    // A map of nothing but bound operators names no member any answer holds.
    private static boolean isPlainBound(Map<?, ?> map) {
        return !map.isEmpty() && map.keySet().stream()
                .allMatch(key -> key instanceof String operator && BOUND_KEYS.contains(operator));
    }

    /** How many leaf constraints a condition actually carries. */
    public static int constraintCount(Object condition) {
        if (condition == null || Boolean.FALSE.equals(condition)) {
            return 0;
        }
        if (condition instanceof Bound) {
            return 1;
        }
        if (condition instanceof Map<?, ?> map) {
            int n = 0;
            for (Object value : map.values()) {
                n += constraintCount(value);
            }
            return n;
        }
        if (condition instanceof Collection<?> collection) {
            int n = 0;
            for (Object value : collection) {
                n += constraintCount(value);
            }
            return n;
        }
        return 1;
    }

    private static boolean matchesObject(Map<String, Object> condition, Object value) {
        if (!(value instanceof Map<?, ?> served)) {
            return false;
        }
        for (Map.Entry<String, Object> entry : condition.entrySet()) {
            Object want = entry.getValue();
            if (constraintCount(want) == 0) {
                continue;
            }
            if (!matchesValue(want, served.get(entry.getKey()))) {
                return false;
            }
        }
        return true;
    }

    /**
     * Whether one value satisfies one want.
     *
     * <p>An ABSENT member arrives here as {@code null}, which is exactly what "not in your plan"
     * looks like. Every branch below must therefore reject it, which is what makes an unserved
     * member fail a match rather than pass it.
     */
    private static boolean matchesValue(Object want, Object got) {
        // A list in the answer matches when one of its elements does, so the branches below each
        // compare one element.
        if (got instanceof List<?> elements) {
            for (Object element : elements) {
                if (matchesValue(want, element)) {
                    return true;
                }
            }
            return false;
        }
        if (want instanceof Bound bound) {
            return bound.matches(got);
        }
        if (want instanceof Collection<?> anyOf) {
            for (Object entry : anyOf) {
                if (matchesValue(entry, got)) {
                    return true;
                }
            }
            return false;
        }
        if (want instanceof Map<?, ?> nested) {
            @SuppressWarnings("unchecked")
            Map<String, Object> typed = (Map<String, Object>) nested;
            return matchesObject(typed, got);
        }
        if (want instanceof String text) {
            // Providers are lowercase slugs on the wire and a caller should not have to know that,
            // so a string compares without case.
            return got instanceof String other
                    && text.toLowerCase(Locale.ROOT).equals(other.toLowerCase(Locale.ROOT));
        }
        if (want instanceof Number number) {
            return got instanceof Number other
                    && Double.compare(number.doubleValue(), other.doubleValue()) == 0;
        }
        return want.equals(got);
    }

    /** The key set a {@link Bound} is built from, for a caller reading a condition back. */
    public static final Set<String> BOUND_KEYS = Set.of("gte", "gt", "lte", "lt");

    /** A condition as a plain map, for building one from parsed JSON. */
    public static Map<String, Object> of(Map<String, Object> entries) {
        return new LinkedHashMap<>(entries);
    }
}
