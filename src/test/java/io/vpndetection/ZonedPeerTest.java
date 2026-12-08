package io.vpndetection;

import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;
import org.junit.jupiter.api.Test;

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
                String bare = peer.trim();
                assertEquals(bare.substring(0, bare.indexOf('%')), found.ip().orElseThrow());
                assertEquals(0, http.calls.size(), peer);
            }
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
