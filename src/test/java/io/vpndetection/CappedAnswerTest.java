package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.vpndetection.middleware.Condition;
import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletionException;

/**
 * What a capped answer does: an answer with {@code cap_reached} true (a free key past its
 * organization's full answers for the day, a paid key past its quota or overage cap) carries the
 * basics, with no {@code is_vpn} and no AS type, and a lookup RAISES it as {@code quota_exceeded}
 * rather than return it, so an integration cannot run on without the fields it was built on without
 * noticing. The answer rides on the error, where {@code is_vpn} and {@code asn.type} read absent,
 * never false or empty. The answers are the corpus's own, from a public address, since a bogon is
 * answered locally and would pass every case vacuously.
 */
final class CappedAnswerTest {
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
        assertEquals(true, body.get("cap_reached").asBoolean());
        return body;
    }

    // The same basics without the flag: an answer that merely lacks the members, which raises
    // nothing, so a member's absence is read off the answer alone.
    private static ObjectNode lean() throws IOException {
        ObjectNode body = basics();
        body.remove("cap_reached");
        return body;
    }

    private static StubHttpClient serving(JsonNode body) {
        return StubHttpClient.of(Map.of(IP, StubHttpClient.Route.ok(body.toString())));
    }

    private static final String MESSAGE =
            "the organization's lookups with every field are used; this answer has the basics";

    // The failure a capped answer is: quota_exceeded, status 200, never retried, no figure or plan.
    private static VPNDetectionException assertCapped(VPNDetectionException err, String why) {
        assertEquals(ErrorKind.QUOTA_EXCEEDED, err.kind(), why);
        assertFalse(err.retryable(), why + ": retryable");
        assertEquals(200, err.statusCode().orElseThrow(), why + ": status");
        assertTrue(err.retryAfter().isEmpty(), why + ": no Retry-After");
        assertEquals(MESSAGE, err.getMessage(), why + ": message");
        return err;
    }

    // The held members of the answer a capped error carries read as absence.
    private static void assertBasics(Result basics, String why) {
        assertEquals(IP, basics.ip(), why);
        assertEquals(Optional.of(true), basics.capReached(), why);
        assertTrue(basics.isVpn().isEmpty(), why + ": an absent is_vpn is empty, never false");
        assertNull(basics.raw().getIsVpn(), why + ": is_vpn is not in the answer");
        assertNull(basics.asn().orElseThrow().getType(), why + ": asn.type is null, never empty");
    }

    @ParameterizedTest
    @ValueSource(strings = {"free-key-basics", "cap-reached-answer"})
    void aCappedLookupRaisesQuotaExceededCarryingTheBasics(String name) throws IOException {
        StubHttpClient http = serving(corpus(name));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").retries(2).build()) {
            VPNDetectionException err = assertThrows(VPNDetectionException.class, () -> client.lookup(IP), name);

            assertCapped(err, name);
            assertBasics(err.result().orElseThrow(), name);
            assertEquals(1, http.calls.size(), name + ": a capped answer is never retried");
        }
    }

    @Test
    void myIpWithAKeyRaisesToo() throws IOException {
        ObjectNode body = basics();
        body.put("ip", "203.0.114.7");
        StubHttpClient http = StubHttpClient.of(Map.of("myip", StubHttpClient.Route.ok(body.toString())));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").retries(2).build()) {
            VPNDetectionException err = assertThrows(VPNDetectionException.class, client::myIp);

            assertCapped(err, "myIp");
            assertEquals("203.0.114.7", err.result().orElseThrow().ip());
            assertEquals(Optional.of(true), err.result().orElseThrow().capReached());
            assertEquals(1, http.calls.size(), "never retried");
        }
    }

    @Test
    void everyCappedBatchEntryIsItsErrorAndTheBatchReturns() throws IOException {
        ObjectNode full = corpus("free-key-full-answer");
        full.put("ip", "8.8.8.8");
        StubHttpClient http = StubHttpClient.of(Map.of(
                IP, StubHttpClient.Route.ok(basics().toString()),
                "8.8.8.8", StubHttpClient.Route.ok(full.toString())));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").retries(2).build()) {
            Map<String, BatchResult> out = client.lookupBatch(List.of(IP, "8.8.8.8"));

            assertEquals(List.of(IP, "8.8.8.8"), new ArrayList<>(out.keySet()));
            assertFalse(out.get(IP).isSuccess(), "the capped entry is its error");
            VPNDetectionException err = assertCapped(out.get(IP).error().orElseThrow(), "entry");
            assertBasics(err.result().orElseThrow(), "entry");
            assertEquals(Optional.of(true), out.get("8.8.8.8").orElseThrow().isVpn(), "the other entry answers");
            assertEquals(Optional.of(false), out.get("8.8.8.8").orElseThrow().capReached());
            assertThrows(VPNDetectionException.class, out.get(IP)::orElseThrow);
            assertEquals(1, http.calls.size(), "one batch request, nothing retried");
        }
    }

    @Test
    void aCachedCappedAnswerRaisesAgainWithTheSameAnswerAndNoRequest() throws IOException {
        StubHttpClient http = serving(basics());
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build()) {
            VPNDetectionException first = assertThrows(VPNDetectionException.class, () -> client.lookup(IP));
            VPNDetectionException second = assertThrows(VPNDetectionException.class, () -> client.lookup(IP));

            assertCapped(second, "from the cache");
            assertSame(first.result().orElseThrow(), second.result().orElseThrow(), "the cached answer");
            assertEquals(1, http.calls.size(), "the second raise was answered from the cache");
            BatchResult entry = client.lookupBatch(List.of(IP)).get(IP);
            assertCapped(entry.error().orElseThrow(), "a batch entry from the cache");
            assertEquals(1, http.calls.size());
        }
    }

    // The one error a capped answer is, named: everything assertCapped reads, on the subclass.
    private static CappedAnswerException assertNamed(VPNDetectionException err, String why) {
        CappedAnswerException capped = assertInstanceOf(CappedAnswerException.class, err, why);
        assertCapped(capped, why);
        assertBasics(capped.result().orElseThrow(), why);
        return capped;
    }

    @ParameterizedTest
    @ValueSource(strings = {"free-key-basics", "cap-reached-answer"})
    void aCappedLookupThrowsTheNamedSubclass(String name) throws IOException {
        StubHttpClient http = serving(corpus(name));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").retries(2).build()) {
            CappedAnswerException err = assertThrows(CappedAnswerException.class, () -> client.lookup(IP), name);

            assertNamed(err, name);
            assertEquals(1, http.calls.size(), name + ": never retried");
        }
    }

    @Test
    void myIpWithAKeyThrowsTheNamedSubclass() throws IOException {
        ObjectNode body = basics();
        body.put("ip", "203.0.114.7");
        StubHttpClient http = StubHttpClient.of(Map.of("myip", StubHttpClient.Route.ok(body.toString())));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").retries(2).build()) {
            CappedAnswerException err = assertThrows(CappedAnswerException.class, client::myIp);

            assertEquals(ErrorKind.QUOTA_EXCEEDED, err.kind());
            assertEquals(200, err.statusCode().orElseThrow());
            assertFalse(err.retryable());
            assertEquals("203.0.114.7", err.result().orElseThrow().ip());
            assertEquals(Optional.of(true), err.result().orElseThrow().capReached());
            assertEquals(1, http.calls.size(), "never retried");
        }
    }

    @Test
    void aCappedBatchEntrysValueIsTheNamedSubclass() throws IOException {
        StubHttpClient http = serving(basics());
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build()) {
            BatchResult entry = client.lookupBatch(List.of(IP)).get(IP);

            assertFalse(entry.isSuccess());
            assertNamed(entry.error().orElseThrow(), "entry");
            assertNamed(assertThrows(CappedAnswerException.class, entry::orElseThrow), "orElseThrow");
        }
    }

    @Test
    void aCachedCappedAnswerThrowsTheNamedSubclassOnEveryHit() throws IOException {
        StubHttpClient http = serving(basics());
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build()) {
            CappedAnswerException first = assertThrows(CappedAnswerException.class, () -> client.lookup(IP));
            CappedAnswerException second = assertThrows(CappedAnswerException.class, () -> client.lookup(IP));
            BatchResult entry = client.lookupBatch(List.of(IP)).get(IP);

            assertNamed(second, "a lookup from the cache");
            assertNamed(entry.error().orElseThrow(), "a batch entry from the cache");
            assertSame(first.result().orElseThrow(), second.result().orElseThrow(), "the cached answer");
            assertEquals(1, http.calls.size(), "every hit after the first was answered from the cache");
        }
    }

    @Test
    void anAsyncLookupFailsWithTheNamedSubclass() throws IOException {
        try (VPNDetection client = VPNDetection.builder().httpClient(serving(basics())).apiKey("k").build()) {
            CompletionException wrapped = assertThrows(CompletionException.class,
                    () -> client.lookupAsync(IP).join());

            assertNamed(assertInstanceOf(VPNDetectionException.class, wrapped.getCause()), "lookupAsync");
        }
    }

    // The catch every existing caller wrote: it keeps catching, with the kind, the status and the
    // answer a bare QUOTA_EXCEEDED carried; and the README's catch of the subclass ahead of it.
    @Test
    void aCatchOfTheBaseErrorStillCatchesItAndTheSubclassCatchesFirst() throws IOException {
        try (VPNDetection client = VPNDetection.builder().httpClient(serving(basics())).apiKey("k").build()) {
            try {
                client.lookup(IP);
                fail("a capped answer returned");
            } catch (VPNDetectionException e) {
                assertEquals(ErrorKind.QUOTA_EXCEEDED, e.kind());
                assertEquals(200, e.statusCode().orElseThrow());
                assertEquals(Optional.of(true), e.result().orElseThrow().capReached());
            }

            String caught = "none";
            try {
                client.lookup(IP);
            } catch (CappedAnswerException e) {
                caught = "capped:" + e.result().orElseThrow().ip();
            } catch (VPNDetectionException e) {
                caught = "base";
            }
            assertEquals("capped:" + IP, caught);
        }
    }

    // Only a capped answer is the subclass: a 429 with no Retry-After is the same kind, status 429
    // and no answer, as the bare error, and a failing entry's value stays the bare error too.
    @Test
    void aSpentQuotaThatIsNotACappedAnswerStaysTheBareError() {
        StubHttpClient http = StubHttpClient.of(Map.of(IP, new StubHttpClient.Route(429,
                "{\"error\": \"the allowance is spent\"}", Map.of())));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").retries(2).build()) {
            VPNDetectionException err = assertThrows(VPNDetectionException.class, () -> client.lookup(IP));

            assertEquals(VPNDetectionException.class, err.getClass(), "not the capped subclass");
            assertEquals(ErrorKind.QUOTA_EXCEEDED, err.kind());
            assertEquals(429, err.statusCode().orElseThrow());
            assertTrue(err.result().isEmpty());
            assertEquals(1, http.calls.size(), "a spent quota is sent once");
        }
    }

    @Test
    void aFullAnswerWithCapReachedFalseNeverRaises() throws IOException {
        for (String name : List.of("free-key-full-answer", "free-location-asn")) {
            ObjectNode body = corpus(name);
            body.put("ip", IP);
            try (VPNDetection client = VPNDetection.builder().httpClient(serving(body)).build()) {
                Result result = client.lookup(IP);
                assertEquals(IP, result.ip(), name);
                assertTrue(result.capReached().isEmpty() || !result.capReached().get(), name);
            }
        }
    }

    // A member the wire leaves out reads as absence, whatever the flag says: nothing in the answer
    // turns the held members into false or an empty string.
    @Test
    void anAnswerWithoutIsVpnOrTheAsnsTypeReadsThemAbsent() throws IOException {
        StubHttpClient http = serving(lean());
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build()) {
            Result result = client.lookup(IP);

            assertEquals(IP, result.ip());
            assertTrue(result.isVpn().isEmpty(), "an absent is_vpn is empty");
            assertNull(result.raw().getIsVpn(), "is_vpn is not in the answer");
            assertNull(result.asn().orElseThrow().getType(), "asn.type is null");
            assertTrue(result.capReached().isEmpty());
            assertEquals(1, http.calls.size(), "an answer that reads is not retried");
        }
    }

    // The member is the one thing the wire may leave out: sent, it is a boolean.
    @Test
    void anIsVpnThatIsNotABooleanIsStillARetriedServerErrorAndAnEntryNotRead() throws IOException {
        for (String value : List.of("0", "1", "\"true\"", "\"yes\"", "{}", "[]", "[true]")) {
            ObjectNode body = lean();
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

    // A served false is a verdict, and reads present: only a member the wire left out is empty.
    @Test
    void aServedFalseIsNotAMemberTheWireLeftOut() throws IOException {
        ObjectNode body = lean();
        body.put("is_vpn", false);
        try (VPNDetection client = VPNDetection.builder().httpClient(serving(body)).build()) {
            Result result = client.lookup(IP);

            assertEquals(Optional.of(false), result.isVpn());
            assertEquals(Boolean.FALSE, result.raw().getIsVpn());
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
    void aConditionOnIsVpnIsAPlanGapForAnAnswerWithoutItAndNeverBlocks() throws IOException {
        List<String> warnings = new ArrayList<>();
        Core<String> core = core(serving(lean()), Map.of("is_vpn", true), Options.OnMissingField.WARN, warnings);

        Lookup looked = core.evaluate(IP);

        assertFalse(looked.isBlocked(), "a member the answer lacks never matches, and is never read as false");
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("blockCondition names is_vpn,"), warnings.get(0));
    }

    @Test
    void aConditionOnIsVpnNamedInAnAnyOfIsReportedToo() throws IOException {
        List<String> warnings = new ArrayList<>();
        Core<String> core = coreAnyOf(serving(lean()), List.of(Map.of("is_vpn", true), Map.of("is_tor", true)),
                Options.OnMissingField.WARN, warnings);

        assertFalse(core.evaluate(IP).isBlocked());
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("blockCondition names is_vpn,"), warnings.get(0));
    }

    // The client's cache hands the second request the first's answer, which still lacks is_vpn.
    @Test
    void aCachedAnswerStillLacksIsVpnForTheNextRequest() throws IOException {
        StubHttpClient http = serving(lean());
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
        ObjectNode body = lean();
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
            assertTrue(bogon.capReached().isEmpty(), "a bogon carries no cap_reached, so it never raises");
        }
    }
}
