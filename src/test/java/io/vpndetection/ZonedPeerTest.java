package io.vpndetection;

import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ZonedPeerTest {
    // A link-local peer reads off a socket as "fe80::1%eth0": the zone names an interface on this
    // host and is no part of the address, so the peer is the private one it is, answered locally,
    // and no failed lookup for failClosed to refuse.
    @Test
    void aLinkLocalPeerWithItsZoneIsAPrivateAddressNotAFailedLookup() {
        for (String peer : List.of("fe80::1%eth0", "fe80:0:0:0:1:2:3:4%2", " fe80::1%eth0 ")) {
            StubHttpClient http = StubHttpClient.of(Map.of());
            try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
                Core<String> core = new Core<>(new Options<String>().client(client).failClosed(true)
                        .blockCondition(Map.of("is_vpn", true)).onWarn(warning -> { }), request -> peer);

                Lookup found = core.evaluate("request");
                assertFalse(found.isBlocked(), peer);
                assertTrue(found.error().isEmpty(), peer);
                assertTrue(found.result().orElseThrow().isBogon(), peer);
                assertEquals(peer.trim(), found.ip().orElseThrow());
                assertEquals(peer.trim(), found.result().orElseThrow().ip());
                assertEquals(0, http.calls.size(), peer);
            }
        }
    }

    // Whoever writes the header writes the zone too, and it can be any text, so the log names the
    // address without it.
    @Test
    void theWarningNamesAPrivatePeerWithoutItsZone() {
        StubHttpClient http = StubHttpClient.of(Map.of());
        List<String> warnings = new ArrayList<>();
        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            Core<String> core = new Core<>(new Options<String>().client(client).onWarn(warnings::add),
                    request -> "fe80::1%anything a visitor likes");

            core.evaluate("request");

            assertEquals(1, warnings.size(), warnings.toString());
            assertTrue(warnings.get(0).contains("fe80::1, which is not a public address"), warnings.get(0));
            assertFalse(warnings.get(0).contains("visitor likes"), warnings.get(0));
        }
    }

    // The lookup and the batch answer a zoned bogon themselves, under the text as passed.
    @Test
    void aZonedBogonSendsNothingAndKeepsItsText() {
        List<String> zoned = List.of("fe80::1%eth0", "::1%lo", "fe80::1%eth0.100", "::ffff:10.0.0.1%eth0");
        StubHttpClient http = StubHttpClient.of(Map.of());
        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            for (String ip : zoned) {
                Result answer = client.lookup(ip);
                assertTrue(answer.isBogon(), ip);
                assertEquals(ip, answer.ip());
            }
            LinkedHashMap<String, BatchResult> batch = client.lookupBatch(zoned);
            assertEquals(zoned, List.copyOf(batch.keySet()));
            batch.forEach((ip, entry) -> assertEquals(ip, entry.orElseThrow().ip()));
            assertEquals(List.of(), http.calls);
        }
    }

    // The API refuses an address carrying a zone, so the middleware asks about a public peer without it.
    @Test
    void aPublicPeerWithAZoneIsAskedAboutWithoutIt() {
        String bare = "2606:4700:4700::1111";
        StubHttpClient http = StubHttpClient.of(Map.of(
                bare, StubHttpClient.Route.ok("{\"ip\": \"" + bare + "\", \"is_vpn\": false}")));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            Core<String> core = new Core<>(new Options<String>().client(client), request -> bare + "%eth0");

            assertEquals(bare, core.evaluate("request").ip().orElseThrow());
            String sent = VPNDetection.DEFAULT_BASE_URL + "/2606%3A4700%3A4700%3A%3A1111";
            assertEquals(List.of(sent), http.calls);
        }
    }

    // Only a zone on an IPv6 address is dropped: anything else with a percent sign is no address,
    // and a failed lookup as before.
    @Test
    void aPercentSignAnywhereElseIsNotDropped() {
        for (String peer : List.of("10.0.0.1%eth0", "%eth0", "fe80::1%")) {
            StubHttpClient http = StubHttpClient.of(Map.of());
            try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
                Core<String> core = new Core<>(new Options<String>().client(client).failClosed(true)
                        .blockCondition(Map.of("is_vpn", true)).onWarn(warning -> { }), request -> peer);

                Lookup found = core.evaluate("request");
                assertTrue(found.error().isPresent(), peer);
                assertTrue(found.isBlocked(), peer);
            }
        }
    }
}
