package io.vpndetection;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** An answer is the caller's own: what it changes there reaches no later call's. */
class CacheCopyTest {
    private static final String IP = "45.83.91.1";

    @Test
    void changingAnAnswerDoesNotChangeTheNextCachedOne() {
        StubHttpClient stub = StubHttpClient.of(Map.of(IP, StubHttpClient.Route.ok(
                "{\"ip\": \"" + IP + "\", \"is_vpn\": true, \"is_hosting\": true,"
                        + " \"hosting\": {\"provider\": \"m247\", \"provider_name\": \"M247\","
                        + " \"confidence\": \"high\", \"last_seen\": \"2026-09-02\"}, \"vpn\": {}}")));
        try (VPNDetection client = VPNDetection.builder().httpClient(stub).build()) {
            Result asServed = client.lookup(IP);
            change(asServed);
            Result cached = client.lookup(IP);
            assertUnchanged(cached);
            change(cached);
            assertUnchanged(client.lookup(IP));
            Result entry = client.lookupBatch(List.of(IP)).get(IP).orElseThrow();
            assertUnchanged(entry);
            change(entry);
            assertUnchanged(client.lookup(IP));
            assertEquals(1, stub.calls.size(), "everything after the first was the cache's");
        }
    }

    @Test
    void changingABatchEntryDoesNotChangeTheCachedOne() {
        StubHttpClient stub = StubHttpClient.echoing(java.time.Duration.ZERO);
        try (VPNDetection client = VPNDetection.builder().httpClient(stub).build()) {
            Result entry = client.lookupBatch(List.of("8.8.8.8")).get("8.8.8.8").orElseThrow();
            entry.raw().setIsVpn(true);
            assertEquals(Optional.of(false), client.lookup("8.8.8.8").isVpn());
        }
    }

    // A capped answer fails both calls, and none is served today. The batch's failure is what the
    // lookup waiting on it is handed.
    @Test
    void aCappedAnswerTwoCallsShareIsStillEachOnesOwn() throws InterruptedException {
        StubHttpClient stub = StubHttpClient.gated(ip -> StubHttpClient.Route.ok(
                "{\"ip\": \"" + IP + "\", \"is_vpn\": true, \"cap_reached\": true}"));
        AtomicReference<VPNDetectionException> batched = new AtomicReference<>();
        AtomicReference<VPNDetectionException> waited = new AtomicReference<>();
        try (VPNDetection client = VPNDetection.builder().httpClient(stub).build()) {
            Thread batch = new Thread(() ->
                    batched.set(client.lookupBatch(List.of(IP)).get(IP).error().orElseThrow()));
            batch.start();
            stub.awaitArrivals(1);
            Thread lookup = new Thread(() ->
                    waited.set(assertThrows(VPNDetectionException.class, () -> client.lookup(IP))));
            lookup.start();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (lookup.getState() != Thread.State.WAITING && System.nanoTime() < deadline) {
                Thread.onSpinWait();
            }
            stub.release();
            batch.join(5000);
            lookup.join(5000);

            batched.get().result().orElseThrow().raw().setIsVpn(false);
            assertEquals(Optional.of(true), waited.get().result().orElseThrow().isVpn());
            assertEquals(1, stub.calls.size(), "the lookup waited on the batch's request");
        }
    }

    private static void change(Result result) {
        result.hosting().orElseThrow().setProvider("changed");
        result.raw().setIsVpn(false);
    }

    private static void assertUnchanged(Result result) {
        assertEquals("m247", result.hosting().orElseThrow().getProvider());
        assertEquals(Optional.of(true), result.isVpn());
    }
}
