package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;
import io.vpndetection.model.Entitlement;
import io.vpndetection.model.EntitlementPlan;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

/** The Java-specific API surface, as distinct from the shared corpus in {@link ConformanceTest}. */
class ClientTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static JsonNode data;

    private static final List<String> ADDRESSES = addresses(6001);

    @BeforeAll
    static void loadCorpus() throws IOException {
        data = MAPPER.readTree(Path.of("testdata", "testdata.json").toFile());
    }

    /**
     * The key is trimmed, blanks alone are no key, and a control character in it is refused where
     * it is set. Through 6.4.2 an empty key or one of blanks went out as a bare {@code Bearer}, a
     * padded one padded and a tab inside one as itself, while a CR, LF, NUL or DEL failed every
     * call with the JDK's raw {@code IllegalArgumentException}.
     */
    @Test
    void theKeyIsTrimmedAndAControlCharacterInItIsRefusedWhereItIsSet() {
        StubHttpClient http = StubHttpClient.echoing(Duration.ZERO);

        for (String key : java.util.List.of(" \tsecret-key\r\n", " \t \n", "")) {
            try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey(key).cacheEnabled(false).build()) {
                client.lookup("1.1.1.1");
            }
        }

        assertEquals("Bearer secret-key", http.authorizations.get(0));
        assertNull(http.authorizations.get(1), "a key of blanks still sent an Authorization header");
        assertNull(http.authorizations.get(2), "an empty key still sent an Authorization header");
        for (String key : java.util.List.of("se\tcret", "se\rcret", "se\ncret", "se\u0000cret", "se\u007fcret",
                "secret\r\nX-Injected: 1", "se\u0085cret")) {
            IllegalArgumentException err = assertThrows(IllegalArgumentException.class,
                    () -> VPNDetection.builder().apiKey(key), "accepted " + key);
            assertFalse(err.getMessage().contains("cret"), "the refusal quoted the key: " + err.getMessage());
        }
        assertEquals(3, http.calls.size());
    }

    /**
     * The JDK sends a header as ASCII: through 6.9.1 a key holding {@code é} went out with a
     * {@code ?} in its place, and one holding a character past U+00FF failed every call with the
     * JDK's raw {@code IllegalArgumentException}, whose message quoted the key.
     */
    @Test
    void aKeyHoldingACharacterOutsideAsciiIsRefusedWhereItIsSet() {
        for (String key : List.of("sécret", "sÿcret", "sĀcret", "s中cret", "s😀cret")) {
            IllegalArgumentException err = assertThrows(IllegalArgumentException.class,
                    () -> VPNDetection.builder().apiKey(key), "accepted " + key);
            assertFalse(err.getMessage().contains("cret"), "the refusal quoted the key: " + err.getMessage());
        }
        assertDoesNotThrow(() -> VPNDetection.builder().apiKey("vd_k~!#$%&'*+-.^_`|0123456789"));
    }

    @Test
    void isBogonIsOnTheClientAndAgreesWithTheStandaloneForm() {
        try (VPNDetection client = VPNDetection.create()) {
            for (JsonNode c : data.get("isBogon")) {
                String ip = c.get("ip").asText();
                assertEquals(c.get("expect").asBoolean(), client.isBogon(ip),
                        ip + " (" + c.get("why").asText() + ")");
                assertEquals(Bogon.isBogon(ip), client.isBogon(ip),
                        ip + ": client and standalone form disagree");
            }
        }
    }

    @Test
    void batchConcurrencyIsConfigurablePerCall() {
        StubHttpClient http = StubHttpClient.echoing(Duration.ofMillis(20));
        try (VPNDetection client = VPNDetection.builder()
                .httpClient(http).cacheEnabled(false).build()) {
            client.lookupBatch(ADDRESSES, new BatchOptions().concurrency(3));

            assertEquals(7, http.calls.size(), "one request per chunk of 1000");
            assertTrue(http.peak.get() <= 3,
                    "peak in flight was " + http.peak.get() + ", expected at most 3");
            assertTrue(http.peak.get() > 1, "requests should still overlap");
        }
    }

    @Test
    void aPerCallConcurrencyOverridesTheClientDefault() {
        StubHttpClient http = StubHttpClient.echoing(Duration.ofMillis(20));
        // Instance default of 2, raised to 6 for this one batch.
        try (VPNDetection client = VPNDetection.builder()
                .httpClient(http).cacheEnabled(false).concurrency(2).build()) {
            client.lookupBatch(ADDRESSES, new BatchOptions().concurrency(6));

            assertTrue(http.peak.get() > 2,
                    "override ignored: peak was " + http.peak.get() + ", expected above 2");
            assertTrue(http.peak.get() <= 6,
                    "peak in flight was " + http.peak.get() + ", expected at most 6");
        }
    }

    @Test
    void withoutAnOverrideTheClientConcurrencyStillApplies() {
        StubHttpClient http = StubHttpClient.echoing(Duration.ofMillis(20));
        try (VPNDetection client = VPNDetection.builder()
                .httpClient(http).cacheEnabled(false).concurrency(2).build()) {
            client.lookupBatch(ADDRESSES);

            assertTrue(http.peak.get() <= 2,
                    "peak in flight was " + http.peak.get() + ", expected at most 2");
        }
    }

    @Test
    void retriesAreConfigurablePerCall() {
        StubHttpClient http = StubHttpClient.of(Map.of("9.9.9.9",
                new StubHttpClient.Route(500, "{\"error\": \"lookup failed\"}", Map.of())));
        try (VPNDetection client = VPNDetection.builder()
                .httpClient(http).cacheEnabled(false).retries(0).build()) {
            assertThrows(VPNDetectionException.class,
                    () -> client.lookup("9.9.9.9", new LookupOptions().retries(2)));

            // 1 initial attempt plus 2 retries, rather than the instance's 0.
            assertEquals(3, http.calls.size());
        }
    }

    // Through 6.10.0 a negative per-call count was read as none, so a failing lookup, myIp,
    // myEntitlement or batch was sent once, and a bogon or a cached address answered it.
    @Test
    void aNegativeRetryCountIsRefusedWhereItIsSet() {
        for (int retries : new int[] {-1, Integer.MIN_VALUE}) {
            assertThrows(IllegalArgumentException.class, () -> new LookupOptions().retries(retries));
            assertThrows(IllegalArgumentException.class, () -> new BatchOptions().retries(retries));
            assertThrows(IllegalArgumentException.class,
                    () -> new io.vpndetection.middleware.Options<String>().retries(retries));
        }
        assertEquals(0, new LookupOptions().retries(0).retriesOrNull());
    }

    // The transport here ignores the request's own timeout and outlasts every bound, so only a race
    // the client owns ends the call in time, and only the per-call bound names 200ms.
    @Test
    void aPerCallTimeoutBelowTheClientsFiresAsARetryableNetworkError() {
        StubHttpClient http = StubHttpClient.hanging();
        LookupOptions quick = new LookupOptions().requestTimeout(Duration.ofMillis(200));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).cacheEnabled(false)
                .retries(0).requestTimeout(Duration.ofSeconds(10)).build()) {
            Map<String, Executable> calls = new LinkedHashMap<>();
            calls.put("lookup", () -> client.lookup("9.9.9.9", quick));
            calls.put("myIp", () -> client.myIp(quick));
            calls.put("myEntitlement", () -> client.myEntitlement(quick));

            for (Map.Entry<String, Executable> call : calls.entrySet()) {
                long started = System.nanoTime();
                VPNDetectionException e = assertThrows(VPNDetectionException.class, call.getValue());
                long took = Duration.ofNanos(System.nanoTime() - started).toMillis();

                assertEquals(ErrorKind.NETWORK, e.kind(), call.getKey());
                assertTrue(e.retryable(), call.getKey());
                assertTrue(e.getMessage().contains("after 200ms"), call.getKey() + ": " + e.getMessage());
                assertTrue(took < 5000, call.getKey() + " took " + took + "ms, past its own bound");
            }
        }
    }

    @Test
    void aPerCallTimeoutBoundsEveryChunkOfABatch() {
        StubHttpClient http = StubHttpClient.hanging();
        try (VPNDetection client = VPNDetection.builder().httpClient(http).cacheEnabled(false)
                .retries(0).requestTimeout(Duration.ofSeconds(10)).build()) {
            long started = System.nanoTime();
            LinkedHashMap<String, BatchResult> got = client.lookupBatch(addresses(1500),
                    new BatchOptions().requestTimeout(Duration.ofMillis(200)));
            long took = Duration.ofNanos(System.nanoTime() - started).toMillis();

            assertEquals(2, http.calls.size(), "one request per chunk");
            assertEquals(1500, got.size());
            for (BatchResult answer : got.values()) {
                VPNDetectionException e = answer.error().orElseThrow();
                assertEquals(ErrorKind.NETWORK, e.kind());
                assertTrue(e.getMessage().contains("after 200ms"), e.getMessage());
            }
            assertTrue(took < 5000, "the batch took " + took + "ms, past its own bound");
        }
    }

    // Per ATTEMPT: a timeout is retryable, and each retry starts a fresh budget rather than
    // inheriting whatever the first attempt left.
    @Test
    void aTimedOutAttemptIsRetriedWithAFreshBudget() {
        StubHttpClient http = StubHttpClient.hanging();
        try (VPNDetection client = VPNDetection.builder().httpClient(http).cacheEnabled(false)
                .retries(0).build()) {
            long started = System.nanoTime();
            assertThrows(VPNDetectionException.class, () -> client.lookup("9.9.9.9",
                    new LookupOptions().retries(2).requestTimeout(Duration.ofMillis(150))));
            long took = Duration.ofNanos(System.nanoTime() - started).toMillis();

            assertEquals(3, http.calls.size());
            assertTrue(took >= 450, "took " + took + "ms, less than three attempts of 150ms each");
        }
    }

    // An injected client keeps its own, looser bound; the request path's still applies per lookup.
    @Test
    void theMiddlewareTimeoutHoldsForAnInjectedClient() {
        try (VPNDetection client = VPNDetection.builder().httpClient(StubHttpClient.hanging())
                .cacheEnabled(false).requestTimeout(Duration.ofSeconds(10)).build()) {
            Core<String> core = new Core<>(new Options<String>().client(client)
                    .timeout(Duration.ofMillis(200)), request -> request);

            Lookup answer = core.evaluate("9.9.9.9");
            VPNDetectionException e = answer.error().orElseThrow();
            assertEquals(ErrorKind.NETWORK, e.kind());
            assertTrue(e.getMessage().contains("after 200ms"), e.getMessage());
            assertFalse(answer.isBlocked(), "a failed lookup fails open");
        }
    }

    /**
     * A timeout no attempt can meet is refused where it is SET, not on every call.
     *
     * <p>Before 6.2.1 a duration past {@code Long.MAX_VALUE} nanoseconds built a client whose every
     * call then threw a raw {@code ArithmeticException: long overflow}. The boundary is asserted on
     * both sides, so a check against the wrong unit fails, and on every surface that takes one.
     */
    @Test
    void aTimeoutNoAttemptCanMeetIsRefusedWhereItIsSet() {
        StubHttpClient http = StubHttpClient.of(Map.of());
        Duration longest = Duration.ofNanos(Long.MAX_VALUE);

        for (Duration refused : new Duration[] {Duration.ZERO, Duration.ofMillis(-1),
                longest.plusNanos(1), ChronoUnit.FOREVER.getDuration()}) {
            assertThrows(IllegalArgumentException.class,
                    () -> VPNDetection.builder().httpClient(http).requestTimeout(refused),
                    refused + " was accepted by the builder");
            assertThrows(IllegalArgumentException.class,
                    () -> new LookupOptions().requestTimeout(refused),
                    refused + " was accepted per call");
            assertThrows(IllegalArgumentException.class,
                    () -> new BatchOptions().requestTimeout(refused),
                    refused + " was accepted per call");
            assertThrows(IllegalArgumentException.class,
                    () -> new OauthOptions().requestTimeout(refused),
                    refused + " was accepted per call");
        }
        assertDoesNotThrow(
                () -> VPNDetection.builder().httpClient(http).requestTimeout(Duration.ofNanos(1)).build());
        assertDoesNotThrow(
                () -> VPNDetection.builder().httpClient(http).requestTimeout(longest).build());
        assertEquals(0, http.calls.size(), "refusing a timeout reached the network");
    }

    /**
     * A cache no answer can live in is refused where it is SET, not built.
     *
     * <p>Through 7.1.0 a TTL of zero, a negative one or one nanosecond built a client that cached
     * nothing, and a size of zero the same, while a negative size threw Caffeine's own {@code
     * IllegalArgumentException} out of {@code build()}. The boundary is asserted on both sides: a
     * TTL of 999,999 ns is refused and one millisecond kept, a size of 0 refused and 1 kept.
     */
    @Test
    void aCacheSizeOrTtlNoCacheCanKeepIsRefusedWhereItIsSet() {
        StubHttpClient http = StubHttpClient.of(Map.of());

        for (long refused : new long[] {0, -1, Long.MIN_VALUE}) {
            IllegalArgumentException err = assertThrows(IllegalArgumentException.class,
                    () -> VPNDetection.builder().httpClient(http).cacheSize(refused),
                    "a cacheSize of " + refused + " was accepted by the builder");
            assertTrue(err.getMessage().contains("cacheSize"), err.getMessage());
        }
        for (Duration refused : new Duration[] {Duration.ZERO, Duration.ofNanos(-1), Duration.ofMillis(-1),
                Duration.ofNanos(1), Duration.ofNanos(999_999), ChronoUnit.FOREVER.getDuration().negated()}) {
            IllegalArgumentException err = assertThrows(IllegalArgumentException.class,
                    () -> VPNDetection.builder().httpClient(http).cacheTtl(refused),
                    "a cacheTtl of " + refused + " was accepted by the builder");
            assertTrue(err.getMessage().contains("cacheTtl"), err.getMessage());
        }
        assertThrows(NullPointerException.class, () -> VPNDetection.builder().cacheTtl(null));
        assertDoesNotThrow(() -> VPNDetection.builder().httpClient(http).cacheSize(1)
                .cacheTtl(Duration.ofMillis(1)).build().close());
        assertDoesNotThrow(() -> VPNDetection.builder().httpClient(http).cacheSize(Long.MAX_VALUE)
                .cacheTtl(Duration.ofDays(30)).build().close());
        assertEquals(0, http.calls.size(), "refusing a cache option reached the network");
    }

    /**
     * A trailing slash on the base URL is dropped rather than doubled into every path, which
     * production answers with a redirect this client does not follow. The stub answers ANY path, so
     * a doubled one fails at the assertion on the URL rather than as an unknown route.
     */
    @Test
    void aTrailingSlashOnTheBaseUrlIsNotDoubledIntoThePath() {
        StubHttpClient http = StubHttpClient.responding(path -> switch (path) {
            case "api/v1/database/list" -> StubHttpClient.Route.ok(
                    "{\"databases\": [{\"base\": \"vpn_ip\", \"name\": \"VPN IP\","
                            + " \"summary\": \"vpn_ip rows\","
                            + " \"license_type\": \"standard\", \"in_term\": true, \"open\": false,"
                            + " \"starts\": \"2026-01-01T00:00:00.000Z\", \"expires\": null,"
                            + " \"renews_at\": null, \"notice_due_at\": null,"
                            + " \"standing\": \"licensed\", \"versions\": [{\"id\":"
                            + " \"vpn_ip_extended_v1\", \"version\": 1, \"formats\":"
                            + " [{\"format\": \"mmdb\", \"bytes\": 1234}]}]}]}");
            default -> StubHttpClient.Route.ok("{\"ip\": \"45.83.91.1\", \"is_vpn\": false}");
        });

        for (String baseUrl : new String[] {"https://staging.vpndetection.io/",
                "https://staging.vpndetection.io//"}) {
            try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k")
                    .cacheEnabled(false).baseUrl(baseUrl).build()) {
                client.lookup("45.83.91.1");
                client.database().list();
            }
        }
        assertEquals(List.of(
                "https://staging.vpndetection.io/45.83.91.1",
                "https://staging.vpndetection.io/api/v1/database/list",
                "https://staging.vpndetection.io/45.83.91.1",
                "https://staging.vpndetection.io/api/v1/database/list"), http.calls);
    }

    // No cap on what one call takes: chunking to the endpoint's 1000 is the client's job.
    @Test
    void aBatchOfAnyLengthIsSentAsChunksOfAThousand() {
        List<String> ips = addresses(2500);
        StubHttpClient http = StubHttpClient.echoing(Duration.ZERO);
        try (VPNDetection client = VPNDetection.builder().httpClient(http).cacheEnabled(false).build()) {
            LinkedHashMap<String, BatchResult> got = client.lookupBatch(ips);

            assertEquals(3, http.calls.size(), "three requests in all");
            assertEquals(List.of(500, 1000, 1000),
                    http.batchSizes.stream().sorted().collect(Collectors.toList()),
                    "every request is a POST /batch of at most 1000");
            assertEquals(ips, new ArrayList<>(got.keySet()));
            for (String ip : ips) {
                assertEquals(ip, got.get(ip).orElseThrow().ip(), ip + " should be answered for itself");
            }
        }
    }

    // A semaphore with no permits would admit no chunk, and the batch would wait forever.
    @Test
    void aPerCallConcurrencyBelowOneIsRefusedBeforeAnyRequest() {
        StubHttpClient http = StubHttpClient.echoing(Duration.ZERO);
        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            for (int concurrency : new int[] {0, -1}) {
                BatchOptions options = new BatchOptions().concurrency(concurrency);
                // Bounded from outside: an unrefused value blocks the calling thread for good.
                VPNDetectionException e = assertTimeoutPreemptively(Duration.ofSeconds(5), () -> assertThrows(
                        VPNDetectionException.class, () -> client.lookupBatch(List.of("1.1.1.1"), options)));
                assertEquals(ErrorKind.BAD_REQUEST, e.kind());
                assertEquals("concurrency must be at least 1, got " + concurrency, e.getMessage());
            }
            assertEquals(0, http.calls.size());
        }
    }

    @Test
    void aTierGatedFlagIsEmptyRatherThanFalse() {
        StubHttpClient http = StubHttpClient.of(Map.of(
                "1.1.1.1", StubHttpClient.Route.ok("{\"ip\": \"1.1.1.1\", \"is_vpn\": false}"),
                "8.8.8.8", StubHttpClient.Route.ok(
                        "{\"ip\": \"8.8.8.8\", \"is_vpn\": false, \"is_hosting\": false}")));

        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            Result free = client.lookup("1.1.1.1");
            assertTrue(free.isHosting().isEmpty(), "a plan that omits the field answers nothing");
            assertFalse(free.isHosting().orElse(false), "orElse(false) still reads false");

            Result paid = client.lookup("8.8.8.8");
            assertEquals(Optional.of(false), paid.isHosting(),
                    "a plan that includes the field and answers false keeps the false");
        }
    }

    @Test
    void asyncLookupsResolveToTheSameAnswers() {
        StubHttpClient http = StubHttpClient.echoing(Duration.ofMillis(5));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            assertEquals("1.1.1.1", client.lookupAsync("1.1.1.1").join().ip());

            LinkedHashMap<String, BatchResult> got = client.lookupBatchAsync(ADDRESSES).join();
            assertEquals(ADDRESSES, new ArrayList<>(got.keySet()));
            assertTrue(got.values().stream().allMatch(BatchResult::isSuccess));
        }
    }

    @Test
    void aSuppliedExecutorIsNotShutDownWithTheClient() {
        ExecutorService executor = Executors.newCachedThreadPool();
        try (VPNDetection client = VPNDetection.builder()
                .httpClient(StubHttpClient.echoing(Duration.ZERO)).executor(executor).build()) {
            client.lookup("1.1.1.1");
        }
        assertFalse(executor.isShutdown(), "the client must not close an executor it was handed");
        executor.shutdown();
    }

    // Enough addresses for seven chunks of the batch endpoint's 1000, so a concurrency bound has
    // something to bound: one request per chunk, and only the chunks overlap.
    private static List<String> addresses(int count) {
        List<String> out = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            out.add("9." + (1 + i / 65536) + "." + (i / 256 % 256) + "." + (i % 256));
        }
        return List.copyOf(out);
    }
    private static final String ENTITLEMENT_BODY = """
            {
              "org_id": "85bb51e4-2eb6-4a31-8e4d-02ba8b98fe61",
              "apikey": {
                "id": "0ab424cc-7619-4dad-b027-afacdc2cedb0",
                "expires": null,
                "allowed_cidrs": []
              },
              "plan": {"key": "max", "name": "Max", "tier": "max"},
              "usage": {
                "requests": 580,
                "quota": 5000000,
                "hard_limit": null,
                "window_start": "2026-09-04T07:00:00Z",
                "window_end": "2026-10-04T07:00:00Z"
              }
            }
            """;

    @Test
    void myIpClassifiesTheCallingAddress() {
        StubHttpClient http = StubHttpClient.of(Map.of(
                "myip", StubHttpClient.Route.ok("{\"ip\": \"45.83.91.1\", \"is_vpn\": true}")));

        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            Result result = client.myIp();
            assertEquals("45.83.91.1", result.ip());
            assertEquals(java.util.Optional.of(true), result.isVpn());
        }
    }

    @Test
    void myIpIsNotCached() {
        // The cache is keyed by address, and which address this is IS the question.
        StubHttpClient http = StubHttpClient.of(Map.of(
                "myip", StubHttpClient.Route.ok("{\"ip\": \"45.83.91.1\", \"is_vpn\": true}")));

        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            client.myIp();
            client.myIp();
            assertEquals(2, http.calls.size());
        }
    }

    @Test
    void myEntitlementReportsThePlanAndTheUsage() {
        StubHttpClient http = StubHttpClient.of(Map.of(
                "api/v1/entitlement", StubHttpClient.Route.ok(ENTITLEMENT_BODY)));

        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            Entitlement ent = client.myEntitlement();
            assertEquals("max", ent.getPlan().getKey());
            assertEquals("Max", ent.getPlan().getName());
            assertEquals(EntitlementPlan.TierEnum.MAX, ent.getPlan().getTier());
            assertEquals(580L, ent.getUsage().getRequests());
            assertEquals(5000000L, ent.getUsage().getQuota());
            // Null means NEVER stop, which is not the same as a limit of zero.
            assertNull(ent.getUsage().getHardLimit());
            assertTrue(ent.getApikey().getAllowedCidrs().isEmpty());
        }
    }

    @Test
    void myEntitlementIsNotCached() {
        // The whole point is what has been spent.
        StubHttpClient http = StubHttpClient.of(Map.of(
                "api/v1/entitlement", StubHttpClient.Route.ok(ENTITLEMENT_BODY)));

        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            client.myEntitlement();
            client.myEntitlement();
            assertEquals(2, http.calls.size());
        }
    }

    @Test
    void afterCloseACallThatNeedsTheClientsThreadsSaysTheClientIsClosed() {
        StubHttpClient http = StubHttpClient.echoing(Duration.ZERO);
        VPNDetection client = VPNDetection.builder().httpClient(http).build();
        client.lookup("1.1.1.1");
        client.close();

        for (CompletableFuture<?> call : List.of(client.lookupAsync("8.8.8.8"), client.myIpAsync(),
                client.myEntitlementAsync(), client.lookupBatchAsync(List.of("8.8.8.8")))) {
            ExecutionException failed = assertThrows(ExecutionException.class, call::get);
            assertClosed(failed.getCause());
        }
        assertClosed(assertThrows(RuntimeException.class,
                () -> client.lookupBatch(List.of("8.8.8.8", "9.9.9.9"))));
        assertEquals(1, http.calls.size(), "nothing was sent after close");

        // The calling thread's own calls still work, a batch with nothing to send among them.
        assertEquals("8.8.8.8", client.lookup("8.8.8.8").ip(), "and no address was left waiting on a request");
        assertEquals(3, client.lookupBatch(List.of("8.8.8.8", "1.1.1.1", "10.0.0.1")).size());
    }

    private static void assertClosed(Throwable failure) {
        VPNDetectionException closed = assertInstanceOf(VPNDetectionException.class, failure);
        assertEquals(ErrorKind.BAD_REQUEST, closed.kind());
        assertTrue(closed.getMessage().contains("closed"), closed.getMessage());
    }

    // A rejected task must give back the permit taken for it, or the batches after it wait forever.
    @Test
    void aSuppliedExecutorThatRejectsATaskHoldsNoPermit() {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        AtomicBoolean full = new AtomicBoolean(true);
        Executor executor = task -> {
            if (full.get()) {
                throw new RejectedExecutionException("full");
            }
            pool.execute(task);
        };
        try (VPNDetection client = VPNDetection.builder().httpClient(StubHttpClient.echoing(Duration.ZERO))
                .executor(executor).concurrency(1).build()) {
            assertThrows(RejectedExecutionException.class, () -> client.lookupBatch(List.of("8.8.8.8")));
            full.set(false);

            assertTimeoutPreemptively(Duration.ofSeconds(10),
                    () -> assertTrue(client.lookupBatch(List.of("8.8.8.8")).get("8.8.8.8").isSuccess()));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void myEntitlementSurfacesAnUnauthorizedKey() {
        StubHttpClient http = StubHttpClient.of(Map.of(
                "api/v1/entitlement",
                new StubHttpClient.Route(401, "{\"error\": \"invalid API key\"}", Map.of())));

        try (VPNDetection client = VPNDetection.builder().httpClient(http).retries(0).build()) {
            assertThrows(VPNDetectionException.class, client::myEntitlement);
        }
    }

}
