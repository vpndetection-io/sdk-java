package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The client's own JDK transport against a real local server. The stubs elsewhere answer whatever
 * body type they like, so only this suite reaches the buffering behind the request timeout.
 */
class TransportTest {
    private final CountDownLatch release = new CountDownLatch(1);
    private final ExecutorService handlers = Executors.newCachedThreadPool();
    private final List<String> authorizations = new CopyOnWriteArrayList<>();
    private final AtomicInteger spentLookups = new AtomicInteger();
    private final AtomicInteger spentBatches = new AtomicInteger();
    private static final String SPENT = "this address's quota without an API key is used until it resets; "
            + "a free key answers on: https://app.vpndetection.io/auth/signup"
            + "?utm_source=api&utm_medium=referral&utm_campaign=keyless-limit";
    private HttpServer server;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(handlers);
        server.createContext("/", this::answer);
        server.start();
    }

    @AfterEach
    void stop() {
        release.countDown();
        server.stop(0);
        handlers.shutdownNow();
    }

    // Every adapter's README builds its core from a key alone; the stubs elsewhere never see a header.
    @Test
    void theMiddlewareSendsTheKeyItIsGiven() {
        Core<String> core = new Core<>(new Options<String>().apiKey("k")
                .baseUrl("http://127.0.0.1:" + server.getAddress().getPort()), request -> request);

        Lookup answer = core.evaluate("1.1.1.1");

        assertEquals(java.util.Optional.of(true), answer.result().orElseThrow().isVpn());
        assertEquals(List.of("Bearer k"), authorizations);
    }

    @Test
    void aServedAnswerAndAnErrorBodyBothArriveWhole() {
        try (VPNDetection client = clientWithTimeout(Duration.ofSeconds(10))) {
            assertEquals(java.util.Optional.of(true), client.lookup("1.1.1.1").isVpn());

            VPNDetectionException e = assertThrows(VPNDetectionException.class,
                    () -> client.lookup("notanip"));
            assertEquals(ErrorKind.BAD_REQUEST, e.kind());
            assertEquals("not a valid IP address", e.getMessage());
        }
    }

    // The JDK stops a request's clock once the headers arrive, so this one would otherwise wait
    // for the server to give up.
    @Test
    void theTimeoutCoversABodyThatStallsAfterItsHeaders() {
        try (VPNDetection client = clientWithTimeout(Duration.ofMillis(300))) {
            assertTimesOut(() -> client.lookup("8.8.8.8"), "after 300ms");
        }
    }

    @Test
    void aPerCallTimeoutBelowTheClientsFiresOnTheRealTransport() {
        try (VPNDetection client = clientWithTimeout(Duration.ofSeconds(10))) {
            assertTimesOut(() -> client.lookup("9.9.9.9",
                    new LookupOptions().requestTimeout(Duration.ofMillis(300))), "after 300ms");
            assertTimesOut(() -> client.lookup("8.8.8.8",
                    new LookupOptions().requestTimeout(Duration.ofMillis(300))), "after 300ms");
        }
    }

    // Where a runtime bounds each read rather than the whole attempt, a full stall proves nothing;
    // this body never stops arriving, one byte at a time.
    @Test
    void theTimeoutCoversABodyThatTricklesIn() {
        try (VPNDetection client = clientWithTimeout(Duration.ofMillis(300))) {
            assertTimesOut(() -> client.lookup("7.7.7.7"), "after 300ms");
        }
    }

    // The second call carries no override, so a per-call value that stuck to the client fails it.
    @Test
    void anOauthRequestIsHeldToItsTimeoutOverTheBody() {
        try (VPNDetection client = clientWithTimeout(Duration.ofMillis(700))) {
            assertTimesOut(() -> client.oauth().exchangeDeviceCode("sdk-java-test", "mo_dc_stall",
                    new OauthOptions().requestTimeout(Duration.ofMillis(300))), "after 300ms");
            assertTimesOut(() -> client.oauth().exchangeDeviceCode("sdk-java-test", "mo_dc_stall"),
                    "after 700ms");
        }
    }

    // A 429 without Retry-After is a keyless lookup past its address's quota: the
    // API's word is final, so it is sent once with retries on, whatever the call.
    @Test
    void aLookupPastASpentQuotaIsSentOnceAndReachesTheCallerAsQuotaExceeded() {
        try (VPNDetection client = VPNDetection.builder()
                .baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                .cacheEnabled(false)
                .retries(2)
                .build()) {
            VPNDetectionException e = assertThrows(VPNDetectionException.class, () -> client.lookup("6.6.6.6"));

            assertEquals(ErrorKind.QUOTA_EXCEEDED, e.kind());
            assertFalse(e.retryable());
            assertEquals(SPENT, e.getMessage());
            assertEquals(1, spentLookups.get(), "a spent quota was sent again");
        }
    }

    @Test
    void aBatchPastASpentQuotaIsSentOnceAndEveryAddressCarriesQuotaExceeded() {
        try (VPNDetection client = VPNDetection.builder()
                .baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                .cacheEnabled(false)
                .retries(2)
                .build()) {
            BatchResult entry = client.lookupBatch(List.of("6.6.6.6")).get("6.6.6.6");

            assertFalse(entry.isSuccess());
            VPNDetectionException e = entry.error().orElseThrow();
            assertEquals(ErrorKind.QUOTA_EXCEEDED, e.kind());
            assertFalse(e.retryable());
            assertEquals(SPENT, e.getMessage());
            assertEquals(1, spentBatches.get(), "a spent quota was sent again");
        }
    }

    private VPNDetection clientWithTimeout(Duration timeout) {
        return VPNDetection.builder()
                .baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                .cacheEnabled(false)
                .retries(0)
                .requestTimeout(timeout)
                .build();
    }

    private static void assertTimesOut(Runnable call, String bound) {
        long started = System.nanoTime();
        VPNDetectionException e = assertThrows(VPNDetectionException.class, call::run);
        long took = Duration.ofNanos(System.nanoTime() - started).toMillis();

        assertEquals(ErrorKind.NETWORK, e.kind());
        assertTrue(e.retryable());
        assertTrue(e.getMessage().contains(bound), e.getMessage());
        assertTrue(took < 5000, "took " + took + "ms, past the bound");
    }

    // 1.1.1.1 is served, 6.6.6.6 and the batch are past the quota with no Retry-After,
    // notanip is refused, 8.8.8.8 and the token endpoint stall half way through
    // their bodies, 7.7.7.7 trickles its body a byte every 20 ms, and 9.9.9.9 stalls before its
    // headers, each until the test is over.
    private void answer(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        exchange.getResponseHeaders().add("content-type", "application/json");
        OutputStream out = exchange.getResponseBody();
        try {
            switch (path) {
                case "/1.1.1.1":
                    authorizations.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
                    write(exchange, out, 200, "{\"ip\": \"1.1.1.1\", \"is_vpn\": true}");
                    break;
                case "/6.6.6.6":
                    spentLookups.incrementAndGet();
                    write(exchange, out, 429, "{\"error\": \"" + SPENT + "\"}");
                    break;
                case "/batch":
                    spentBatches.incrementAndGet();
                    write(exchange, out, 429, "{\"error\": \"" + SPENT + "\"}");
                    break;
                case "/notanip":
                    write(exchange, out, 400, "{\"error\": \"not a valid IP address\"}");
                    break;
                case "/8.8.8.8":
                    exchange.sendResponseHeaders(200, 100);
                    out.write("{\"ip\": ".getBytes(StandardCharsets.UTF_8));
                    out.flush();
                    stall();
                    break;
                case "/oauth/token":
                    exchange.sendResponseHeaders(200, 100);
                    out.write("{\"access_token\": ".getBytes(StandardCharsets.UTF_8));
                    out.flush();
                    stall();
                    break;
                case "/7.7.7.7":
                    exchange.sendResponseHeaders(200, 400);
                    trickle(out, 400);
                    break;
                default:
                    stall();
                    break;
            }
        } finally {
            // Unlike the body stream's own close, this one does not throw over a short body.
            exchange.close();
        }
    }

    private static void write(HttpExchange exchange, OutputStream out, int status, String body)
            throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, bytes.length);
        out.write(bytes);
    }

    // A byte every 20 ms, so no single read waits long, for longer than any bound here allows.
    private void trickle(OutputStream out, int bytes) throws IOException {
        for (int i = 0; i < bytes; i++) {
            out.write(' ');
            out.flush();
            try {
                if (release.await(20, TimeUnit.MILLISECONDS)) {
                    return;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private void stall() {
        try {
            release.await(30, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
