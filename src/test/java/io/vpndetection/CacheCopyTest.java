package io.vpndetection;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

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

    private static void change(Result result) {
        result.hosting().orElseThrow().setProvider("changed");
        result.raw().setIsVpn(false);
    }

    private static void assertUnchanged(Result result) {
        assertEquals("m247", result.hosting().orElseThrow().getProvider());
        assertEquals(Optional.of(true), result.isVpn());
    }
}
