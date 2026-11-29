package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.vpndetection.middleware.Condition;
import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * What a free-plan key reads past its organization's full answers for the day: the basics, with no
 * {@code is_vpn} and no AS type, and {@code trial_expired} true. {@code isVpn()} stays a plain
 * {@code boolean}, so it reads false, and the answer keeps {@code is_vpn} among the members the wire
 * left out, as its model holds it null: 6.13.0 refused the answer as a retried server error. The
 * answers are the corpus's own, from a public address, since a bogon is answered locally and would
 * pass every case vacuously.
 */
final class BasicsAnswerTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String IP = "146.70.116.130";

    /** A corpus lookup case's body, a deep copy each call. */
    private static ObjectNode corpus(String name) throws IOException {
        for (JsonNode c : MAPPER.readTree(Path.of("testdata", "testdata.json").toFile()).get("lookup")) {
            if (c.get("name").asText().equals(name)) {
                return c.get("body").deepCopy();
            }
        }
        throw new AssertionError("the corpus has no " + name + " case");
    }

    private static ObjectNode basics() throws IOException {
        ObjectNode body = corpus("free-key-basics");
        assertFalse(body.has("is_vpn"), "the corpus's basics have no is_vpn");
        return body;
    }

    private static StubHttpClient serving(JsonNode body) {
        return StubHttpClient.of(Map.of(IP, StubHttpClient.Route.ok(body.toString())));
    }

    @Test
    void aLookupReadsTheBasicsAndKeepsIsVpnAmongTheMembersTheWireLeftOut() throws IOException {
        StubHttpClient http = serving(basics());
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build()) {
            Result result = client.lookup(IP);

            assertEquals(IP, result.ip());
            assertFalse(result.isVpn(), "an absent is_vpn reads false");
            assertNull(result.raw().getIsVpn(), "is_vpn is among the members the wire left out");
            assertEquals(java.util.Optional.of(true), result.trialExpired());
            assertNull(result.asn().orElseThrow().getType());
            assertEquals(1, http.calls.size(), "an answer that reads is not retried");
        }
    }

    @Test
    void myIpReadsTheBasics() throws IOException {
        ObjectNode body = basics();
        body.put("ip", "203.0.114.7");
        StubHttpClient http = StubHttpClient.of(Map.of("myip", StubHttpClient.Route.ok(body.toString())));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build()) {
            Result result = client.myIp();

            assertEquals("203.0.114.7", result.ip());
            assertFalse(result.isVpn());
            assertNull(result.raw().getIsVpn());
            assertEquals(1, http.calls.size());
        }
    }

    @Test
    void everyBatchEntryReadsTheBasicsAndKeepsIsVpnAmongTheLeftOutMembers() throws IOException {
        ObjectNode lean = basics();
        ObjectNode full = corpus("free-key-full-answer");
        full.put("ip", "8.8.8.8");
        StubHttpClient http = StubHttpClient.of(Map.of(
                IP, StubHttpClient.Route.ok(lean.toString()),
                "8.8.8.8", StubHttpClient.Route.ok(full.toString())));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").retries(0).build()) {
            Map<String, BatchResult> out = client.lookupBatch(List.of(IP, "8.8.8.8"));

            Result basics = out.get(IP).orElseThrow();
            assertFalse(basics.isVpn());
            assertNull(basics.raw().getIsVpn(), "the entry's is_vpn was left out");
            Result served = out.get("8.8.8.8").orElseThrow();
            assertTrue(served.isVpn());
            assertEquals(Boolean.TRUE, served.raw().getIsVpn());
        }
    }

    // The member is the one thing the wire may leave out: sent, it is a boolean.
    @Test
    void anIsVpnThatIsNullOrNotABooleanIsStillARetriedServerErrorAndAnEntryNotRead() throws IOException {
        for (String value : List.of("null", "0", "1", "\"true\"", "\"yes\"", "{}", "[]", "[true]")) {
            ObjectNode body = basics();
            body.set("is_vpn", MAPPER.readTree(value));
            StubHttpClient http = serving(body);
            try (VPNDetection client = VPNDetection.builder().httpClient(http).retries(1).build()) {
                VPNDetectionException err = assertThrows(VPNDetectionException.class, () -> client.lookup(IP), value);
                assertEquals(ErrorKind.SERVER_ERROR, err.kind(), value);
                assertEquals(200, err.statusCode().orElseThrow(), value);
                assertEquals(2, http.calls.size(), value + ": retried");
            }
            StubHttpClient batch = serving(body);
            try (VPNDetection client = VPNDetection.builder().httpClient(batch).apiKey("k").retries(0).build()) {
                BatchResult entry = client.lookupBatch(List.of(IP)).get(IP);
                assertFalse(entry.isSuccess(), "an entry holding is_vpn " + value + " is not an answer");
                assertEquals(ErrorKind.SERVER_ERROR, entry.error().orElseThrow().kind(), value);
            }
        }
    }

    // A served false is a verdict, and reads present: only a member the wire left out is held.
    @Test
    void aServedFalseIsNotAMemberTheWireLeftOut() throws IOException {
        ObjectNode body = basics();
        body.put("is_vpn", false);
        try (VPNDetection client = VPNDetection.builder().httpClient(serving(body)).build()) {
            Result result = client.lookup(IP);

            assertFalse(result.isVpn());
            assertEquals(Boolean.FALSE, result.raw().getIsVpn());
        }
    }

    // A paid key past its overage cap answers the basics and is_vpn.
    @Test
    void aKeyPastItsOverageCapStillCarriesIsVpn() throws IOException {
        try (VPNDetection client = VPNDetection.builder().httpClient(serving(corpus("cap-reached-answer"))).build()) {
            Result result = client.lookup(IP);

            assertTrue(result.isVpn());
            assertEquals(Boolean.TRUE, result.raw().getIsVpn());
            assertEquals(java.util.Optional.of(true), result.capReached());
        }
    }

    @Test
    void aCachedAnswerKeepsIsVpnAmongTheMembersTheWireLeftOut() throws IOException {
        StubHttpClient http = serving(basics());
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build()) {
            Result first = client.lookup(IP);
            Result second = client.lookup(IP);

            assertSame(first, second, "the second lookup was answered from the cache");
            assertEquals(1, http.calls.size());
            assertFalse(second.isVpn());
            assertNull(second.raw().getIsVpn());
        }
    }

    /** A middleware core on a client with a key, which reports what it is told to into {@code warnings}. */
    private static Core<String> core(StubHttpClient http, Map<String, Object> condition,
            Options.OnMissingField onMissing, List<String> warnings) {
        VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build();
        return new Core<>(new Options<String>().client(client).blockCondition(condition)
                .onMissingField(onMissing).onWarn(warnings::add), request -> request);
    }

    private static Core<String> coreAnyOf(StubHttpClient http, List<Map<String, Object>> condition,
            Options.OnMissingField onMissing, List<String> warnings) {
        VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build();
        return new Core<>(new Options<String>().client(client).blockCondition(condition)
                .onMissingField(onMissing).onWarn(warnings::add), request -> request);
    }

    @Test
    void aConditionOnIsVpnIsAPlanGapForTheBasicsAndNeverBlocks() throws IOException {
        List<String> warnings = new ArrayList<>();
        Core<String> core = core(serving(basics()), Map.of("is_vpn", true), Options.OnMissingField.WARN, warnings);

        Lookup looked = core.evaluate(IP);

        assertFalse(looked.isBlocked(), "a member the answer lacks never matches, and is never read as false");
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("blockCondition names is_vpn,"), warnings.get(0));
    }

    @Test
    void aConditionOnIsVpnNamedInAnAnyOfIsReportedToo() throws IOException {
        List<String> warnings = new ArrayList<>();
        Core<String> core = coreAnyOf(serving(basics()), List.of(Map.of("is_vpn", true), Map.of("is_tor", true)),
                Options.OnMissingField.WARN, warnings);

        assertFalse(core.evaluate(IP).isBlocked());
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("blockCondition names is_vpn,"), warnings.get(0));
    }

    // The client's cache hands the second request the first's answer, which still lacks is_vpn.
    @Test
    void aCachedAnswerStillLacksIsVpnForTheNextRequest() throws IOException {
        StubHttpClient http = serving(basics());
        Core<String> core = core(http, Map.of("is_vpn", true), Options.OnMissingField.THROW, new ArrayList<>());

        for (int request = 1; request <= 2; request++) {
            IllegalStateException e = assertThrows(IllegalStateException.class, () -> core.evaluate(IP));
            assertTrue(e.getMessage().contains("blockCondition names is_vpn,"), e.getMessage());
        }
        assertEquals(1, http.calls.size(), "the second request was answered from the cache");
    }

    // The same condition against an answer that carries is_vpn is evaluated and blocks, so the
    // cases above are about the missing member and not about a condition that never fires.
    @Test
    void theSameConditionBlocksAnAnswerThatCarriesIsVpn() throws IOException {
        List<String> warnings = new ArrayList<>();
        ObjectNode body = basics();
        body.put("is_vpn", true);
        Core<String> core = core(serving(body), Map.of("is_vpn", true), Options.OnMissingField.THROW, warnings);

        assertTrue(core.evaluate(IP).isBlocked());
        assertEquals(List.of(), warnings);
    }

    @Test
    void aBogonsIsVpnIsAValueAndNothingInItIsMissing() {
        try (VPNDetection client = VPNDetection.builder().httpClient(StubHttpClient.of(Map.of())).build()) {
            Result bogon = client.lookup("10.0.0.1");
            List<Map<String, Object>> condition = List.of(Map.of("is_vpn", true));

            assertEquals(Boolean.FALSE, bogon.raw().getIsVpn());
            assertEquals(List.of(), Condition.missingMembers(condition, bogon));
            assertFalse(Condition.matches(condition, bogon));
        }
    }
}
