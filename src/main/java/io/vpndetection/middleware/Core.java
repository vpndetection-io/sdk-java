package io.vpndetection.middleware;

import io.vpndetection.Bogon;
import io.vpndetection.ErrorKind;
import io.vpndetection.LookupOptions;
import io.vpndetection.Result;
import io.vpndetection.VPNDetection;
import io.vpndetection.VPNDetectionException;
import io.vpndetection.model.UserAgentVerdict;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/**
 * The framework-agnostic half of a web middleware: resolve a client address, classify it, and
 * decide whether the condition matched.
 *
 * <p>An adapter - the Spring Boot starter - keeps only the parts that are genuinely
 * framework-shaped and shares everything here, so the shared conformance corpus is asserted once
 * for Java rather than once per framework.
 */
public final class Core<R> {
    /** The most crawler agents one address is looked up with while it is remembered. */
    public static final int MAX_AGENTS_PER_ADDRESS = 4;

    private static final System.Logger LOG = System.getLogger("io.vpndetection");

    // What the warning about a non-public client address is remembered as.
    private static final String NOT_PUBLIC = "not-public";

    // Longer than any address in brackets with its zone and port.
    private static final int LONGEST_WITH_PORT = 128;
    private static final Pattern DOTTED_QUAD = Pattern.compile("[0-9]{1,3}(\\.[0-9]{1,3}){3}");
    private static final Pattern PORT = Pattern.compile(":[0-9]{1,5}");

    // A failed lookup repeats on every request until it is put right or passes by, so it is logged once a
    // minute per Core, never once per request.
    private static final long LOG_INTERVAL_NANOS = TimeUnit.MINUTES.toNanos(1);

    private final Options<R> options;
    private final VPNDetection client;
    private final LookupOptions lookupOptions;
    private final Function<R, String> selector;
    private final Function<R, String> userAgentOf;
    private final CrawlerAgents agents;
    private final List<Map<String, Object>> condition;
    private final Set<String> warned = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private final LongSupplier nanoTime;
    // A minute of its own for each, so one kind of failure never hides another.
    private final OncePerMinute quotaLine = new OncePerMinute();
    private final OncePerMinute refusedKeyLine = new OncePerMinute();
    private final OncePerMinute passingFailureLine = new OncePerMinute();

    /**
     * @param defaultIpSelector the framework's own accessor, used when the caller named none.
     */
    public Core(Options<R> options, Function<R, String> defaultIpSelector) {
        this(options, defaultIpSelector, null);
    }

    /**
     * @param defaultIpSelector the framework's own accessor, used when the caller named none.
     * @param userAgentOf the request's {@code User-Agent} header, null when absent, which {@link
     *     Options#allowBots} sends with each lookup.
     * @throws IllegalArgumentException when {@code allowBots} is on and {@code userAgentOf} is null,
     *     or a block condition constrains nothing, holds a value no answer can be compared with or a
     *     {@link Bound} with a NaN limit, or writes a bound as a plain map.
     */
    public Core(Options<R> options, Function<R, String> defaultIpSelector, Function<R, String> userAgentOf) {
        this(options, defaultIpSelector, userAgentOf, System::nanoTime);
    }

    // The clock the failure logs are spaced by, which a test moves rather than waits on.
    Core(Options<R> options, Function<R, String> defaultIpSelector, Function<R, String> userAgentOf,
            LongSupplier nanoTime) {
        Condition.validate(options.blockCondition);
        this.nanoTime = nanoTime;
        if (options.allowBots && userAgentOf == null) {
            throw new IllegalArgumentException("vpndetection: allowBots sends the request's User-Agent, "
                    + "so the Core needs a userAgentOf that reads it");
        }
        this.options = options;
        this.condition = options.blockCondition;
        this.selector = options.ipSelector != null ? options.ipSelector : defaultIpSelector;
        this.userAgentOf = options.allowBots ? userAgentOf : null;
        this.agents = options.allowBots ? new CrawlerAgents() : null;

        if (options.client != null) {
            this.client = options.client;
        } else {
            VPNDetection.Builder builder = VPNDetection.builder()
                    .retries(options.retries)
                    .requestTimeout(options.timeout);
            if (options.apiKey != null) {
                builder.apiKey(options.apiKey);
            }
            if (options.baseUrl != null) {
                builder.baseUrl(options.baseUrl);
            }
            this.client = builder.build();
        }
        // Per call rather than only on the client built above, so an injected client is held to
        // the request path's bound too.
        this.lookupOptions = new LookupOptions().retries(options.retries).requestTimeout(options.timeout);
        // An unset environment variable reads as no key and nothing fails, so it is said here, once. A
        // client of the caller's is the caller's to judge.
        if (options.client == null && (options.apiKey == null || options.apiKey.isBlank())) {
            warn("vpndetection: the middleware has no API key, so a block condition may never match. Set one "
                    + "with Options.apiKey (vpndetection.api-key in Spring Boot); yours is at "
                    + "https://app.vpndetection.io.");
        }
    }

    /**
     * Whether a {@code User-Agent} names a crawler, the only kind of agent whose verdict can be {@code
     * verified} or {@code spoofed}. It errs toward a match, which costs a lookup.
     */
    public static boolean namesCrawler(String agent) {
        String lower = asciiLowerCase(agent);
        for (String term : Crawlers.TERMS) {
            if (lower.contains(term)) {
                return true;
            }
        }
        return false;
    }

    // A-Z only: a Unicode lowercase would turn the Kelvin sign into a k, and the terms are ASCII.
    private static String asciiLowerCase(String s) {
        char[] chars = s.toCharArray();
        for (int i = 0; i < chars.length; i++) {
            if (chars[i] >= 'A' && chars[i] <= 'Z') {
                chars[i] += 'a' - 'A';
            }
        }
        return new String(chars);
    }

    /** Whether a condition was configured at all. */
    public boolean isBlocking() {
        return condition != null;
    }

    /**
     * Classify one request. Answers null when {@code skip} claimed it.
     *
     * <p>A failed LOOKUP is not thrown: it lands on {@link Lookup#error()} and the request is let
     * through, or refused with {@code failClosed}. A capped lookup, or a key past its quota (a 429
     * with no answer), is a failed one: the client raised {@link ErrorKind#QUOTA_EXCEEDED}, so no
     * answer is attached ({@link Lookup#result()} is empty) and no condition is evaluated.
     *
     * <p>A failure is also logged, naming its kind, at most once a minute per {@code Core}: {@code
     * quota_exceeded} at ERROR level, {@code unauthorized} and {@code forbidden} at ERROR level, and
     * {@code network}, {@code server_error} and {@code rate_limited} as a warning, which goes to
     * {@link Options#onWarn} when one is set. A {@code bad_request} is not logged, since a visitor
     * can cause one, but for a 404: the API answers no address with one, so the base URL names no
     * lookup API, which is logged at ERROR level on the refused key's minute. What CAN throw is a
     * misconfiguration - a condition naming a member the plan does not serve, with {@code
     * onMissingField} set to THROW.
     */
    public Lookup evaluate(R request) {
        if (options.skip != null && options.skip.test(request)) {
            return null;
        }
        String resolved = selector.apply(request);
        String read = resolved == null ? "" : withoutPort(resolved.trim());
        // The client answers a zoned bogon itself, under the text as read.
        boolean bogon = Bogon.isBogon(read);
        String ip = bogon ? read : withoutZone(read);
        if (ip.isEmpty()) {
            warn("could not resolve a client address from this request; pass an ipSelector that "
                    + "knows where yours comes from");
            return new Lookup(options.failClosed, null, null,
                    new VPNDetectionException(io.vpndetection.ErrorKind.BAD_REQUEST,
                            "no client address on the request"));
        }
        if (bogon) {
            // Expected in local development. Anywhere else it means a proxy sits in front and its
            // own address is what reached us. The zone stays out of the log: whoever writes the
            // header writes it, and it can be any text.
            warn(NOT_PUBLIC, "resolved the client address as " + withoutZone(ip) + ", which is not a "
                    + "public address. If this application runs behind a proxy or load balancer, "
                    + "configure its trusted-proxy setting or pass an ipSelector that reads your "
                    + "edge's header.");
        }

        String header = agents == null ? null : userAgentOf.apply(request);
        CrawlerAgents.Claim claim = agents == null ? null : agents.claim(ip, header);
        String agent = claim == null ? null : claim.agent();
        // A crawler's agent this lookup goes without: past the address's bound, or cut before the name.
        boolean withheld = claim != null ? agent == null : agents != null && agents.nameCutOff(ip, header);
        LookupOptions perCall = agent != null
                ? new LookupOptions().retries(options.retries).requestTimeout(options.timeout).userAgent(agent)
                : lookupOptions;
        Result result;
        try {
            result = client.lookup(ip, perCall);
        } catch (VPNDetectionException e) {
            return failed(ip, e, withheld);
        } catch (RuntimeException e) {
            // Whatever else a lookup throws, a transport of the caller's own included, fails as one that
            // got no response, never out of the request.
            return failed(ip, new VPNDetectionException(ErrorKind.NETWORK, "the lookup failed", e), withheld);
        }
        if (condition != null) {
            // A request that sent no agent has no verdict to lack, whatever the plan serves.
            reportMissing(result, agents != null && agent == null);
        }
        if (agent != null && !result.isBogon() && result.userAgent().isEmpty()) {
            report("allowBots sent the request's User-Agent, and the answer carries no user_agent "
                    + "verdict, so no crawler can be let through: only an answer from a plan that "
                    + "includes it carries one.");
        }
        // A crawler the answer verifies is never refused, whatever the condition says. Past the
        // address's bound no agent was sent, so only the address's own operator can vouch for it.
        boolean verified = claim != null && (agent == null
                ? result.bot().flatMap(b -> Optional.ofNullable(b.getVerified())).orElse(false)
                : result.userAgent().map(UserAgentVerdict::getVerdict)
                        .map(UserAgentVerdict.VerdictEnum.VERIFIED::equals).orElse(false));
        return new Lookup(condition != null && !verified && Condition.matches(condition, result),
                ip, result, null, withheld);
    }

    private Lookup failed(String ip, VPNDetectionException error, boolean agentWithheld) {
        logFailed(error);
        if (error.result().isPresent()) {
            // Nothing of a capped answer is attached: the failure stays, without the answer it carried.
            error = new VPNDetectionException(
                    error.kind(), error.getMessage(), error.statusCode().orElse(null), null, null);
        }
        return new Lookup(options.failClosed, ip, null, error, agentWithheld);
    }

    // A request is let through when its lookup fails, so a site whose key was revoked checks nobody and
    // says nothing unless this does. Past the quota's line, no text of the answer or the request goes in.
    private void logFailed(VPNDetectionException error) {
        String kind = error.kind().name().toLowerCase(Locale.ROOT);
        switch (error.kind()) {
            case QUOTA_EXCEEDED -> {
                if (quotaLine.due()) {
                    LOG.log(System.Logger.Level.ERROR,
                            "vpndetection: lookups are failing with quota_exceeded (" + error.getMessage()
                                    + "), so requests pass without a verdict, or are refused with failClosed. "
                                    + "Lookups answer again once the organization's quota resets or its plan "
                                    + "changes. Logged at most once a minute.");
                }
            }
            case UNAUTHORIZED, FORBIDDEN -> {
                if (refusedKeyLine.due()) {
                    String outcome = options.failClosed
                            ? "requests are refused, as failClosed says" : "requests pass unchecked";
                    LOG.log(System.Logger.Level.ERROR, "vpndetection: lookups are failing with " + kind
                            + ", so " + outcome + ". Check the API key. Logged at most once a minute.");
                }
            }
            case NETWORK, SERVER_ERROR, RATE_LIMITED -> {
                if (passingFailureLine.due()) {
                    String outcome = options.failClosed
                            ? "was refused, as failClosed says" : "passed unchecked";
                    send("vpndetection: a lookup failed with " + kind + ", so the request " + outcome
                            + ". Logged at most once a minute.");
                }
            }
            case BAD_REQUEST -> {
                // A visitor can cause one, so it writes nothing, but for a 404: the API answers no address
                // with one, so nobody is being checked. The URL is left out, since it can hold a login.
                if (error.statusCode().orElse(0) == 404 && refusedKeyLine.due()) {
                    String outcome = options.failClosed
                            ? "requests are refused, as failClosed says" : "requests pass unchecked";
                    LOG.log(System.Logger.Level.ERROR, "vpndetection: lookups are failing with " + kind
                            + " and a 404, which the API answers no address with, so " + outcome
                            + ". Check the base URL. Logged at most once a minute.");
                }
            }
        }
    }

    // Some proxies write a visitor's address with its port, 45.83.91.1:51234 or [2001:db8::1]:443,
    // which is no address: its lookup failed and the request was let through. A bare IPv6 address has
    // colons of its own and is read whole. A visitor can write any length, so length is checked first.
    private static String withoutPort(String text) {
        if (text.length() > LONGEST_WITH_PORT) {
            return text;
        }
        if (text.startsWith("[")) {
            int close = text.indexOf(']');
            if (close < 0 || (close != text.length() - 1 && !PORT.matcher(text.substring(close + 1)).matches())) {
                return text;
            }
            String inside = text.substring(1, close);
            int colon = inside.indexOf(':');
            if (colon < 0) {
                return text;
            }
            // Spring can bracket an IPv4 address and its port together.
            if (close == text.length() - 1 && colon == inside.lastIndexOf(':')) {
                return withoutIpv4Port(inside);
            }
            return CrawlerAgents.unmapped(inside);
        }
        return withoutIpv4Port(text);
    }

    private static String withoutIpv4Port(String text) {
        int colon = text.indexOf(':');
        boolean ported = colon > 0 && DOTTED_QUAD.matcher(text.substring(0, colon)).matches()
                && PORT.matcher(text.substring(colon)).matches();
        return ported ? text.substring(0, colon) : text;
    }

    // A peer can read off a socket with its zone (RFC 4007), which names an interface on this host and
    // which the API refuses, so a public address is asked about without it.
    private static String withoutZone(String ip) {
        int zone = ip.indexOf('%');
        boolean zoned = zone >= 0 && zone < ip.length() - 1 && ip.lastIndexOf(':', zone) >= 0;
        return zoned ? ip.substring(0, zone) : ip;
    }

    private void reportMissing(Result result, boolean noAgentSent) {
        if (options.onMissingField == Options.OnMissingField.IGNORE) {
            return;
        }
        List<String> missing = new ArrayList<>(Condition.missingMembers(condition, result));
        if (noAgentSent) {
            missing.remove("user_agent");
        }
        if (missing.isEmpty()) {
            return;
        }
        report("blockCondition names " + String.join(", ", missing)
                + ", which your plan does not include, so those terms can never match. An absent "
                + "member means \"not in your plan\", not \"checked, and no\".");
    }

    // A field the answer should carry and does not, handled as onMissingField says.
    private void report(String message) {
        if (options.onMissingField == Options.OnMissingField.IGNORE) {
            return;
        }
        if (options.onMissingField == Options.OnMissingField.THROW) {
            throw new IllegalStateException("vpndetection: " + message);
        }
        warn(message);
    }

    // A misconfiguration is the same on every request, so saying so once is a warning and saying
    // so a million times is an outage of its own.
    private void warn(String message) {
        warn(message, message);
    }

    // A message holding what a visitor can write, as an address from a header is, is remembered by
    // its kind: by its text it would be logged and kept once for every address they make up.
    private void warn(String kind, String message) {
        if (warned.add(kind)) {
            send(message);
        }
    }

    private void send(String message) {
        if (options.onWarn != null) {
            options.onWarn.accept(message);
        } else {
            LOG.log(System.Logger.Level.WARNING, message);
        }
    }

    private final class OncePerMinute {
        private boolean logged;
        private long loggedAt;

        synchronized boolean due() {
            long now = nanoTime.getAsLong();
            if (logged && now - loggedAt < LOG_INTERVAL_NANOS) {
                return false;
            }
            logged = true;
            loggedAt = now;
            return true;
        }
    }
}
