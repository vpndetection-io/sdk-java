package io.vpndetection;

import com.sun.net.httpserver.HttpServer;
import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;
import io.vpndetection.middleware.RequestView;
import io.vpndetection.middleware.Selectors;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What the middleware spends on a request, and whose address it asks about. */
class RequestPathTest {
    private static final String IP = "66.249.66.1";
    private static final String CRAWLER = "Googlebot/2.1";
    private static final StubHttpClient.Route DOWN =
            new StubHttpClient.Route(503, "{\"error\": \"down\"}", Map.of());

    @Test
    void anInjectedClientsRetriesAreNotSpentOnARequest() {
        for (boolean allowBots : new boolean[] {false, true}) {
            StubHttpClient stub = StubHttpClient.responding(ip -> DOWN);
            core(VPNDetection.builder().httpClient(stub).retries(2).build(), allowBots).evaluate(IP);
            assertEquals(1, stub.calls.size(), "allowBots " + allowBots);
        }
    }

    @Test
    void anInjectedClientsTimeoutIsNotTheRequests() {
        for (boolean allowBots : new boolean[] {false, true}) {
            VPNDetection client = VPNDetection.builder().httpClient(StubHttpClient.hanging())
                    .requestTimeout(Duration.ofSeconds(30)).build();
            long started = System.nanoTime();
            Lookup lookup = core(client, allowBots).evaluate(IP);
            assertTrue(elapsed(started).compareTo(Duration.ofSeconds(5)) < 0, "allowBots " + allowBots);
            assertEquals(ErrorKind.NETWORK, lookup.error().orElseThrow().kind(), "allowBots " + allowBots);
        }
    }

    // The middleware's own defaults, not the client's two retries and 30 seconds.
    @Test
    void untouchedOptionsAskOnceAndGiveUpWithinSeconds() throws IOException {
        AtomicInteger requests = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            if (requests.incrementAndGet() > 1) {
                return; // never answered
            }
            exchange.sendResponseHeaders(503, -1);
            exchange.close();
        });
        server.start();
        try {
            Core<String> core = new Core<>(new Options<String>().apiKey("k").onWarn(message -> {})
                    .baseUrl("http://127.0.0.1:" + server.getAddress().getPort()), ip -> ip);
            assertEquals(ErrorKind.SERVER_ERROR, core.evaluate(IP).error().orElseThrow().kind());
            assertEquals(1, requests.get());

            long started = System.nanoTime();
            assertEquals(ErrorKind.NETWORK, core.evaluate("45.83.91.1").error().orElseThrow().kind());
            Duration waited = elapsed(started);
            assertTrue(waited.compareTo(Duration.ofSeconds(2)) > 0, waited.toString());
            assertTrue(waited.compareTo(Duration.ofSeconds(5)) < 0, waited.toString());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aBlankHeaderIsNoAddress() {
        Selectors<String> selectors = new Selectors<>(header -> new RequestView(name -> header, () -> IP));
        for (String header : new String[] {"", "   ", null}) {
            assertEquals(IP, selectors.header("CF-Connecting-IP").apply(header), "'" + header + "'");
        }
    }

    // Until a major says otherwise, a depth past the chain answers its left-most entry.
    @Test
    void aForwardedDepthCountsFromTheRightAndPastTheChainTakesTheLeftMost() {
        Selectors<String> selectors = new Selectors<>(header -> new RequestView(name -> header, () -> IP));
        List<String> read = new ArrayList<>();
        for (int depth = 0; depth <= 3; depth++) {
            read.add(selectors.forwardedFor(depth).apply("1.1.1.1, 2.2.2.2"));
        }
        assertEquals(List.of("1.1.1.1", "2.2.2.2", "1.1.1.1", "1.1.1.1"), read);
    }

    @Test
    void failClosedRefusesARequestWithNoAddress() {
        StubHttpClient stub = StubHttpClient.responding(ip -> DOWN);
        Lookup lookup = new Core<>(new Options<String>().failClosed(true).onWarn(message -> {})
                .client(VPNDetection.builder().httpClient(stub).build()), ip -> "").evaluate(IP);
        assertTrue(lookup.isBlocked());
        assertEquals(List.of(), stub.calls);
    }

    private static Core<String> core(VPNDetection client, boolean allowBots) {
        return new Core<>(new Options<String>().client(client).allowBots(allowBots).onWarn(message -> {})
                .timeout(Duration.ofMillis(200)), ip -> ip, ip -> CRAWLER);
    }

    private static Duration elapsed(long startedNanos) {
        return Duration.ofNanos(System.nanoTime() - startedNanos);
    }
}
