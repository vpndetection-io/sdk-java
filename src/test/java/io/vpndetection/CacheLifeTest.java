package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.benmanes.caffeine.cache.Ticker;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * How long an answer stays cached: the client's TTL, except a capped answer ({@code cap_reached}
 * true), which can change as soon as the organization's plan or cap does, or the UTC day turns, so
 * it stays a minute at most, or the TTL where that is shorter, and raises on every hit. The cache's
 * clock is moved rather than waited on, so each row pins the expiry to the instant: still cached a
 * millisecond before it, asked again at it.
 */
class CacheLifeTest {
    private static final String IP = "8.8.8.8";

    // Whether the answer carries cap_reached true (none for a plain answer), the client's TTL and how
    // long the answer must stay cached, all in seconds.
    static Stream<Arguments> lives() {
        return Stream.of(
                Arguments.of(true, 3600, 60),
                Arguments.of(true, 30, 30),
                Arguments.of(false, 3600, 3600),
                Arguments.of(false, 30, 30));
    }

    @ParameterizedTest
    @MethodSource("lives")
    void aLookupsAnswerStaysCachedForItsLife(boolean capped, int ttl, int life) {
        AtomicLong now = new AtomicLong();
        StubHttpClient http = StubHttpClient.of(Map.of(IP, StubHttpClient.Route.ok(body(capped))));
        try (VPNDetection client = client(http, now, ttl)) {
            ask(client, capped);
            now.addAndGet(Duration.ofSeconds(life).minusMillis(1).toNanos());
            ask(client, capped);
            assertEquals(1, http.calls.size(), "still cached a millisecond before its life ends");

            now.addAndGet(Duration.ofMillis(1).toNanos());
            ask(client, capped);
            assertEquals(2, http.calls.size(), "asked again once its life ends");
        }
    }

    @ParameterizedTest
    @MethodSource("lives")
    void aBatchEntryStaysCachedForItsLife(boolean capped, int ttl, int life) {
        AtomicLong now = new AtomicLong();
        StubHttpClient http = StubHttpClient.of(Map.of(IP, StubHttpClient.Route.ok(body(capped))));
        try (VPNDetection client = client(http, now, ttl)) {
            assertEquals(!capped, client.lookupBatch(List.of(IP)).get(IP).isSuccess());
            now.addAndGet(Duration.ofSeconds(life).minusMillis(1).toNanos());
            ask(client, capped);
            assertEquals(1, http.calls.size(), "still cached a millisecond before its life ends");

            now.addAndGet(Duration.ofMillis(1).toNanos());
            ask(client, capped);
            assertEquals(2, http.calls.size(), "asked again once its life ends");
            assertTrue(http.calls.get(1).endsWith("/" + IP), "the second request is the lookup");
        }
    }

    // A lookup: a capped answer raises, from the cache as from the wire.
    private static void ask(VPNDetection client, boolean capped) {
        if (capped) {
            assertEquals(ErrorKind.QUOTA_EXCEEDED, assertThrows(VPNDetectionException.class,
                    () -> client.lookup(IP)).kind());
        } else {
            client.lookup(IP);
        }
    }

    // A plain answer, or one past its organization's allowance.
    private static String body(boolean capped) {
        return capped
                ? "{\"ip\":\"" + IP + "\",\"cap_reached\":true}"
                : "{\"ip\":\"" + IP + "\",\"is_vpn\":false,\"cap_reached\":false}";
    }

    private static VPNDetection client(StubHttpClient http, AtomicLong now, int ttl) {
        Ticker ticker = now::get;
        return VPNDetection.builder()
                .httpClient(http)
                .cacheTtl(Duration.ofSeconds(ttl))
                .cacheTicker(ticker)
                .build();
    }
}
