package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import io.vpndetection.internal.ApiClient;
import io.vpndetection.model.Asn;
import io.vpndetection.model.BitTorrentDetail;
import io.vpndetection.model.BotDetail;
import io.vpndetection.model.CarrierDetail;
import io.vpndetection.model.ClassDetail;
import io.vpndetection.model.DnsResolverDetail;
import io.vpndetection.model.EntitlementPlan;
import io.vpndetection.model.Location;
import io.vpndetection.model.IspproxyDetail;
import io.vpndetection.model.ProxyDetail;
import io.vpndetection.model.PubproxyDetail;
import io.vpndetection.model.SatelliteDetail;
import io.vpndetection.model.SmtpDetail;
import io.vpndetection.model.SshDetail;
import io.vpndetection.model.VpnDetail;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Asserts the shared conformance corpus that every VPNDetection SDK asserts.
 *
 * <p>The corpus is generated into testdata/ and is identical across languages, so a behavior that
 * drifts here fails here rather than surfacing as two client libraries quietly disagreeing about
 * the same address.
 */
class ConformanceTest {
    // The generated models carry java.time.LocalDate, so a bare ObjectMapper cannot read one
    // back. This is the same mapper the client itself deserializes responses with.
    private static final ObjectMapper MAPPER = ApiClient.createDefaultObjectMapper();
    private static JsonNode data;

    @BeforeAll
    static void loadCorpus() throws IOException {
        data = MAPPER.readTree(Path.of("testdata", "testdata.json").toFile());
    }

    @Test
    void isBogonMatchesTheCanonicalRanges() {
        for (JsonNode c : data.get("isBogon")) {
            String ip = c.get("ip").asText();
            assertEquals(c.get("expect").asBoolean(), Bogon.isBogon(ip),
                    ip + " (" + c.get("why").asText() + ")");
        }
    }

    // A server listening on :: sees every IPv4 visitor as ::ffff:a.b.c.d. Read whole that is inside
    // ::ffff:0:0/96, so an SDK that did not unmap answered each one locally as a bogon.
    @Test
    void anIpv4MappedAddressIsTheIpv4AddressItCarries() {
        for (JsonNode c : data.get("ipv4Mapped")) {
            String ip = c.get("ip").asText();
            String carries = c.get("carries").asText();
            boolean expect = c.get("expect").asBoolean();
            assertEquals(expect, Bogon.isBogon(ip), ip + ": isBogon (" + c.get("why").asText() + ")");
            Map<String, StubHttpClient.Route> routes = Map.of(carries,
                    StubHttpClient.Route.ok("{\"ip\": \"" + carries + "\", \"is_vpn\": false}"));

            StubHttpClient http = StubHttpClient.of(routes);
            try (VPNDetection client = clientOn(http).build()) {
                Result r = client.lookup(ip);
                assertEquals(carries, r.ip(), ip + ": the answer names the address it carries");
                assertEquals(expect, r.isBogon(), ip + ": answered locally exactly when a bogon");
                if (expect) {
                    assertEquals(0, http.calls.size(), ip + ": a bogon must not reach the network");
                } else {
                    assertEquals(1, http.calls.size(), ip + ": one request");
                    assertTrue(http.calls.get(0).endsWith("/" + carries), ip + ": sent as " + carries);
                    client.lookup(carries);
                    assertEquals(1, http.calls.size(), ip + ": " + carries + " is then a cache hit");
                }
            }

            // The mapped form alone: asked beside its plain form, a batch that sent the address as
            // given would still have been answered for the plain one.
            StubHttpClient batch = StubHttpClient.of(routes);
            try (VPNDetection client = clientOn(batch).retries(0).build()) {
                LinkedHashMap<String, BatchResult> got = client.lookupBatch(List.of(ip));
                assertEquals(List.of(ip), new ArrayList<>(got.keySet()), ip + ": keyed as passed");
                assertEquals(carries, got.get(ip).orElseThrow().ip(), ip + ": batch answer");
                assertEquals(expect ? List.of() : List.of(carries), batch.batchIps,
                        ip + ": the batch body");
            }

            // Beside its plain form, the mapped form is the same address, sent once: a batch that
            // deduplicated before unmapping sends it twice.
            if (!expect) {
                StubHttpClient both = StubHttpClient.of(routes);
                try (VPNDetection client = clientOn(both).retries(0).cacheEnabled(false).build()) {
                    LinkedHashMap<String, BatchResult> got = client.lookupBatch(List.of(carries, ip));
                    assertEquals(List.of(carries, ip), new ArrayList<>(got.keySet()), ip + ": both keyed as passed");
                    assertEquals(carries, got.get(ip).orElseThrow().ip(), ip + ": the mapped form's answer");
                    assertEquals(List.of(carries), both.batchIps, ip + ": one address on the wire");
                }
            }
        }
    }

    // Each vocabulary case serves a well-formed answer, and each `expect` path, wire names with a
    // number indexing a list, reads the same value off the typed result: the plan's name beside its
    // key, and a tier, standing, license type, format, outcome and proxy match no published list
    // holds (6.13.0 failed the call on each of the first five, measured 2026-11-17).
    @Test
    void everyVocabularyCaseReadsAsServed() throws IOException {
        Map<String, String> paths = Map.of(
                "lookup", "2a02:8388:1a02:9d80::7a",
                "myEntitlement", "api/v1/entitlement",
                "listDatabases", "api/v1/database/list",
                "listDownloads", "api/v1/database/downloads");
        int read = 0;
        for (JsonNode c : data.get("vocabulary").get("cases")) {
            String name = c.get("name").asText();
            String call = c.get("call").asText();
            StubHttpClient http = StubHttpClient.of(Map.of(
                    paths.get(call), StubHttpClient.Route.ok(c.get("answer").toString())));
            Object typed;
            try (VPNDetection client = clientOn(http).apiKey("k").build()) {
                typed = switch (call) {
                    case "lookup" -> client.lookup(c.get("target").asText()).raw();
                    case "myEntitlement" -> client.myEntitlement();
                    case "listDatabases" -> Map.of("databases", client.database().list());
                    case "listDownloads" -> Map.of("downloads", client.database().downloads());
                    default -> throw new AssertionError(name + ": no call " + call);
                };
            }
            JsonNode wire = MAPPER.valueToTree(typed);
            for (Map.Entry<String, JsonNode> expect : c.get("expect").properties()) {
                JsonNode at = wire;
                for (String step : expect.getKey().split("\\.")) {
                    at = step.chars().allMatch(Character::isDigit) ? at.get(Integer.parseInt(step)) : at.get(step);
                }
                assertEquals(expect.getValue().toString(), at.toString(), name + ": " + expect.getKey());
            }
            read++;
        }
        assertEquals(7, read);
    }

    @Test
    void anUnknownVocabularyValueIsNotAKnownOne() {
        JsonNode c = null;
        for (JsonNode each : data.get("vocabulary").get("cases")) {
            if (each.get("name").asText().equals("entitlement-tier-unknown")) {
                c = each;
            }
        }
        assertTrue(c != null, "the corpus has no entitlement-tier-unknown case");
        StubHttpClient http = StubHttpClient.of(Map.of(
                "api/v1/entitlement", StubHttpClient.Route.ok(c.get("answer").toString())));
        try (VPNDetection client = clientOn(http).build()) {
            EntitlementPlan plan = client.myEntitlement().getPlan();

            assertEquals("data", plan.getTier().getValue());
            assertFalse(plan.getTier().isKnown());
            assertEquals(EntitlementPlan.TierEnum.fromValue("data"), plan.getTier());
            assertFalse(EntitlementPlan.TierEnum.FREE.equals(plan.getTier()));
            assertEquals("Data", plan.getName());
        }
    }

    // An AS number is 32 bits unsigned, so the private-use range from 4200000000 is past an int.
    @Test
    void anAsNumberPastAnIntReads() {
        StubHttpClient http = StubHttpClient.of(Map.of("45.83.91.1", StubHttpClient.Route.ok(
                "{\"ip\": \"45.83.91.1\", \"is_vpn\": false, \"asn\": {\"asn\": 4200000001, \"name\": \"n\","
                + " \"domain\": \"d\", \"type\": \"isp\", \"prefix\": \"45.83.91.0/24\", \"country\": \"US\","
                + " \"rpki_status\": \"unknown\"}, \"is_satellite\": true, \"satellite\": {\"asn\": 4200000002}}")));
        try (VPNDetection client = clientOn(http).build()) {
            Result result = client.lookup("45.83.91.1");
            assertEquals(4200000001L, result.asn().orElseThrow().getAsn());
            assertEquals(4200000002L, result.satellite().orElseThrow().getAsn());
        }
    }

    @Test
    void aBogonIsAnsweredLocallyInTheFullMaxShape() throws IOException {
        StubHttpClient http = StubHttpClient.of(Map.of());
        try (VPNDetection client = clientOn(http).build()) {
            Result r = client.lookup("10.0.0.1");

            assertTrue(r.isBogon());
            assertEquals("10.0.0.1", r.ip());
            for (JsonNode flag : data.get("bogonResponse").get("flagsFalse")) {
                String name = flag.asText();
                Optional<?> value = member(r, name);
                assertTrue(value.isPresent(), name + " must be present");
                assertEquals(Boolean.FALSE, value.get(), name + " must be present and false");
            }
            for (JsonNode object : data.get("bogonResponse").get("emptyObjects")) {
                String name = object.asText();
                Optional<?> value = member(r, name);
                assertTrue(value.isPresent(), name + " must be present");
                assertEquals(emptyDetail(name), value.get(), name + " must be present and empty");
            }
            // Every member the shape names beside its two lists: the location, AS, company and
            // abuse contact with every field empty, the web list empty and the hostname empty.
            JsonNode shape = data.get("bogonResponse");
            for (String object : names(shape)) {
                if (List.of("why", "flagsFalse", "emptyObjects").contains(object)) {
                    continue;
                }
                assertEquals(MAPPER.readTree(shape.get(object).toString()), tree(member(r, object).orElse(null)),
                        object + " must carry every field, empty");
            }
            assertEquals(0, http.calls.size(), "a bogon must not reach the network");
        }
    }

    @Test
    void lookupPreservesAbsentVersusFalseAcrossEveryPlanShape() throws IOException {
        for (JsonNode c : data.get("lookup")) {
            String name = c.get("name").asText();
            JsonNode body = c.get("body");
            String ip = body.get("ip").asText();
            StubHttpClient http = StubHttpClient.of(Map.of(ip, new StubHttpClient.Route(
                    c.get("status").asInt(), MAPPER.writeValueAsString(body), Map.of())));

            try (VPNDetection client = clientOn(http).build()) {
                JsonNode expect = c.get("expect");
                Result r;
                if (expect.has("raises")) {
                    // A capped answer raises, and the error's result is the answer the rest reads.
                    JsonNode raises = expect.get("raises");
                    VPNDetectionException err = assertThrows(VPNDetectionException.class,
                            () -> client.lookup(ip), name + ": raises");
                    assertEquals(raises.get("kind").asText(), wire(err.kind()), name);
                    assertEquals(raises.get("retryable").asBoolean(), err.retryable(), name + ": retryable");
                    assertEquals(raises.get("status").asInt(), err.statusCode().orElseThrow(), name + ": status");
                    assertEquals(CAPPED_MESSAGE, err.getMessage(), name + ": message");
                    assertEquals(1, http.calls.size(), name + ": a capped answer is never retried");
                    r = err.result().orElseThrow();
                } else {
                    r = client.lookup(ip);
                }

                assertEquals(expect.get("ip").asText(), r.ip(), name);
                assertEquals(expect.get("isBogon").asBoolean(), r.isBogon(), name);

                JsonNode present = expect.get("present");
                if (present != null) {
                    present.fieldNames().forEachRemaining(field -> {
                        Optional<?> value = member(r, field);
                        assertTrue(value.isPresent(), name + ": " + field + " should be present");
                        assertEquals(present.get(field).asBoolean(), value.get(),
                                name + ": " + field);
                    });
                }
                for (JsonNode absent : orEmpty(expect.get("absent"))) {
                    assertTrue(member(r, absent.asText()).isEmpty(),
                            name + ": " + absent.asText() + " must be ABSENT, not false");
                }
                // The held members read as absence: never false, never an empty string.
                for (JsonNode held : orEmpty(expect.get("heldAbsent"))) {
                    if (held.asText().equals("is_vpn")) {
                        assertTrue(r.isVpn().isEmpty(), name + ": is_vpn reads empty, never false");
                        assertNull(r.raw().getIsVpn(), name + ": is_vpn is not in the answer");
                    } else {
                        assertEquals("asn.type", held.asText(), name);
                        assertNull(r.asn().orElseThrow().getType(), name + ": asn.type reads null, never empty");
                    }
                }
                for (JsonNode empty : orEmpty(expect.get("emptyPresent"))) {
                    String field = empty.asText();
                    assertEquals(emptyDetail(field), member(r, field).orElse(null),
                            name + ": " + field + " must be present and empty");
                }
                // Every other key is a member compared as JSON, through the typed model, so a key
                // the model does not carry fails: a detail, the web list, the location, AS, company
                // and abuse contact, the hostname. None is skipped, so a key the corpus adds fails
                // here until the result carries it.
                for (String field : names(expect)) {
                    if (List.of("ip", "isBogon", "present", "absent", "emptyPresent", "raises", "heldAbsent")
                            .contains(field)) {
                        continue;
                    }
                    JsonNode got = tree(member(r, field).orElse(null));
                    // A member the plan leaves out reads null through the model, which serializes it
                    // as null where the corpus says it is absent; the read is held on its own.
                    if (field.equals("asn") && got.path("type").isNull() && !expect.get(field).has("type")) {
                        assertEquals(null, r.asn().orElseThrow().getType(), name + ": asn.type reads null");
                        ((ObjectNode) got).remove("type");
                    }
                    assertEquals(MAPPER.readTree(expect.get(field).toString()), got, name + ": " + field);
                }
            }
        }
    }

    @Test
    void a429IsClassifiedByRetryAfterNotByItsStatus() throws IOException {
        for (JsonNode c : data.get("errors")) {
            String name = c.get("name").asText();
            Map<String, String> headers = new HashMap<>();
            c.get("headers").fieldNames().forEachRemaining(
                    h -> headers.put(h, c.get("headers").get(h).asText()));
            StubHttpClient http = StubHttpClient.of(Map.of("1.1.1.1", new StubHttpClient.Route(
                    c.get("status").asInt(), MAPPER.writeValueAsString(c.get("body")), headers)));

            // No retries, so a retryable error still surfaces rather than looping.
            try (VPNDetection client = clientOn(http).retries(0).build()) {
                JsonNode expect = c.get("expect");
                VPNDetectionException err = assertThrows(VPNDetectionException.class,
                        () -> client.lookup("1.1.1.1"), name);

                assertEquals(ErrorKind.valueOf(expect.get("kind").asText().toUpperCase()),
                        err.kind(), name);
                assertEquals(expect.get("retryable").asBoolean(), err.retryable(),
                        name + ": retryable");
                if (expect.get("message") != null) {
                    assertEquals(expect.get("message").asText(), err.getMessage(),
                            name + ": message");
                }
                if (expect.get("retryAfterSeconds") != null) {
                    assertEquals(expect.get("retryAfterSeconds").asLong(),
                            err.retryAfter().orElseThrow().toSeconds(), name);
                }
            }
        }
    }

    /**
     * Every refusal the corpus marks non-retryable is sent ONCE with retries ON.
     *
     * <p>The test above runs with retries off, where one request is guaranteed, so its count cannot
     * tell a client that retries a refusal from one that does not.
     */
    @Test
    void aNonRetryableRefusalIsSentOnceWithRetriesOn() throws IOException {
        int checked = 0;
        for (JsonNode c : data.get("errors")) {
            if (c.get("expect").get("retryable").asBoolean()) {
                continue;
            }
            String name = c.get("name").asText();
            Map<String, String> headers = new HashMap<>();
            c.get("headers").fieldNames().forEachRemaining(
                    h -> headers.put(h, c.get("headers").get(h).asText()));
            StubHttpClient http = StubHttpClient.of(Map.of("1.1.1.1", new StubHttpClient.Route(
                    c.get("status").asInt(), MAPPER.writeValueAsString(c.get("body")), headers)));

            try (VPNDetection client = clientOn(http).retries(2).build()) {
                assertThrows(VPNDetectionException.class, () -> client.lookup("1.1.1.1"), name);
                assertEquals(1, http.calls.size(), name + ": a non-retryable refusal was retried");
            }
            checked++;
        }
        assertTrue(checked > 0, "the corpus names no non-retryable refusal to check");
    }

    /**
     * A {@code Retry-After} past 2^31 - 1 ms is waited out on the backoff, still a rate limit
     * carrying the server's value, from a lookup's 429 and a database call's alike. Waited as given,
     * 2147484 held a call 24.8 days, and 9223372036854775807 failed it with a raw
     * {@code ArithmeticException}.
     */
    @Test
    void aRetryAfterTooLongToWaitIsWaitedOnTheBackoff() {
        for (String value : List.of("2147484", "9223372036854775807", "Fri, 31 Dec 9999 23:59:59 GMT")) {
            for (String path : List.of("1.1.1.1", "api/v1/database/metadata")) {
                StubHttpClient http = StubHttpClient.of(Map.of(path, new StubHttpClient.Route(
                        429, "{\"error\": \"too many requests\", \"rc\": \"RATE_LIMITED\"}",
                        Map.of("Retry-After", value))));
                try (VPNDetection client = clientOn(http).retries(1).build()) {
                    String what = value + " on " + path;
                    VPNDetectionException err = assertTimeoutPreemptively(Duration.ofSeconds(5),
                            () -> assertThrows(VPNDetectionException.class, () -> {
                                if (path.equals("1.1.1.1")) {
                                    client.lookup("1.1.1.1");
                                } else {
                                    client.database().metadata("vpn_ip_v1");
                                }
                            }), what);

                    assertEquals(2, http.calls.size(), what + ": requests");
                    assertEquals(ErrorKind.RATE_LIMITED, err.kind(), what);
                    assertTrue(err.retryAfter().orElseThrow().compareTo(Duration.ofMillis(Integer.MAX_VALUE)) > 0,
                            what + ": the server's value");
                }
            }
        }
    }

    /**
     * A {@code Retry-After} is digits, or one of RFC 9110's three date forms in GMT, and nothing
     * else, from a lookup's 429 and a database call's alike. {@code Long.parseLong} took a sign, so
     * {@code +1} was a one-second throttle, and only the IMF-fixdate was read, so an RFC 850 or
     * asctime date made the 429 a spent quota, through 6.4.2.
     */
    @Test
    void aRetryAfterIsDigitsOrAnHttpDateAndNothingElse() {
        java.time.ZonedDateTime at = java.time.ZonedDateTime.now(java.time.ZoneOffset.UTC).plusSeconds(60);
        java.util.function.Function<String, String> format = pattern -> at.format(
                java.time.format.DateTimeFormatter.ofPattern(pattern, Locale.US));
        String imf = format.apply("EEE, dd MMM yyyy HH:mm:ss");
        String asctime = format.apply("EEE MMM ppd HH:mm:ss yyyy");
        int next = at.getYear() + 1;
        Map<String, ErrorKind> cases = new LinkedHashMap<>();
        for (String value : List.of("0", "120", " 7 ", imf + " GMT",
                format.apply("EEEE, dd-MMM-yy HH:mm:ss 'GMT'"), asctime)) {
            cases.put(value, ErrorKind.RATE_LIMITED);
        }
        for (String value : List.of(imf + " +0000", imf + " +0500", imf + " PST", imf + " gmt",
                "Xyz, 01 Jan " + next + " 08:49:37 GMT", "Tue, 31 Nov " + next + " 08:49:37 GMT",
                "Fri, 01 Jan " + next + " 25:00:00 GMT", next + "-01-01T08:49:37Z", "1.5", "+1", "-1",
                "0x10", "1_0", "1e3", "x", "tomorrow")) {
            cases.put(value, ErrorKind.QUOTA_EXCEEDED);
        }
        for (String path : List.of("1.1.1.1", "api/v1/database/metadata")) {
            cases.forEach((value, kind) -> {
                StubHttpClient http = StubHttpClient.of(Map.of(path, new StubHttpClient.Route(
                        429, "{\"rc\": \"RATE_LIMITED\"}", Map.of("Retry-After", value))));
                try (VPNDetection client = clientOn(http).retries(0).build()) {
                    VPNDetectionException err = assertThrows(VPNDetectionException.class, () -> {
                        if (path.equals("1.1.1.1")) {
                            client.lookup("1.1.1.1");
                        } else {
                            client.database().metadata("vpn_ip_v1");
                        }
                    }, value);
                    assertEquals(kind, err.kind(), "'" + value + "' on " + path);
                }
            });
        }

        StubHttpClient http = StubHttpClient.of(Map.of("1.1.1.1", new StubHttpClient.Route(
                429, "{\"rc\": \"RATE_LIMITED\"}", Map.of("Retry-After", imf + " GMT"))));
        try (VPNDetection client = clientOn(http).retries(0).build()) {
            VPNDetectionException err = assertThrows(VPNDetectionException.class, () -> client.lookup("1.1.1.1"));
            long wait = err.retryAfter().orElseThrow().toSeconds();
            assertTrue(wait >= 55 && wait <= 60, "a date is the seconds until it, in GMT: " + wait);
        }
    }

    @Test
    void batchDedupesShortCircuitsBogonsAndKeysByAddress() {
        JsonNode c = batchCase("dedup-bogon-and-order-free-keying");
        StubHttpClient http = StubHttpClient.of(Map.of(
                "1.1.1.1", StubHttpClient.Route.ok("{\"ip\": \"1.1.1.1\", \"is_vpn\": false}"),
                "8.8.8.8", StubHttpClient.Route.ok("{\"ip\": \"8.8.8.8\", \"is_vpn\": false}")));

        try (VPNDetection client = clientOn(http).build()) {
            LinkedHashMap<String, BatchResult> got = client.lookupBatch(strings(c.get("input")));
            JsonNode expect = c.get("expect");

            assertEquals(strings(expect.get("keys")), new ArrayList<>(got.keySet()));
            assertEquals(expect.get("httpRequests").asInt(), http.calls.size());
            for (JsonNode bogon : expect.get("bogonKeys")) {
                assertTrue(got.get(bogon.asText()).orElseThrow().isBogon(),
                        bogon.asText() + " should be a local answer");
            }
        }
    }

    @Test
    void oneBadAddressDoesNotLoseTheRestOfTheBatch() {
        JsonNode c = batchCase("partial-failure-does-not-fail-the-batch");
        StubHttpClient http = StubHttpClient.of(Map.of(
                "1.1.1.1", StubHttpClient.Route.ok("{\"ip\": \"1.1.1.1\", \"is_vpn\": false}")));

        try (VPNDetection client = clientOn(http).retries(0).build()) {
            LinkedHashMap<String, BatchResult> got = client.lookupBatch(strings(c.get("input")));
            JsonNode expect = c.get("expect");

            assertEquals(strings(expect.get("keys")), new ArrayList<>(got.keySet()));
            for (JsonNode bad : expect.get("errorKeys")) {
                BatchResult entry = got.get(bad.asText());
                assertFalse(entry.isSuccess(), bad.asText() + " should carry its error");
                assertEquals(expect.get("errorKinds").get(bad.asText()).asText(),
                        wire(entry.error().orElseThrow().kind()), bad.asText());
            }
            assertEquals(Optional.of(false), got.get("1.1.1.1").orElseThrow().isVpn(),
                    "the good address still answered");
        }
    }

    @Test
    void aServedIsBogonReachesTheResult() {
        StubHttpClient http = StubHttpClient.of(Map.of(
                "8.8.8.8", StubHttpClient.Route.ok("{\"ip\": \"8.8.8.8\", \"is_bogon\": true, \"is_vpn\": false}"),
                "8.8.4.4", StubHttpClient.Route.ok("{\"ip\": \"8.8.4.4\", \"is_bogon\": false, \"is_vpn\": false}"),
                "1.1.1.1", StubHttpClient.Route.ok("{\"ip\": \"1.1.1.1\", \"is_vpn\": false}")));

        try (VPNDetection client = clientOn(http).cacheEnabled(false).build()) {
            assertTrue(client.lookup("8.8.8.8").isBogon(), "lookup: the served true");
            assertFalse(client.lookup("1.1.1.1").isBogon(), "lookup: an absent is_bogon is false");
            LinkedHashMap<String, BatchResult> got = client.lookupBatch(List.of("8.8.8.8", "8.8.4.4"));
            assertTrue(got.get("8.8.8.8").orElseThrow().isBogon(), "batch: the served true");
            assertFalse(got.get("8.8.4.4").orElseThrow().isBogon(), "batch: the served false");
        }
    }

    @Test
    void aServedProviderNameIsATypedMemberOfEachDetail() {
        StubHttpClient http = StubHttpClient.of(Map.of(
                "9.9.9.9", StubHttpClient.Route.ok("{\"ip\": \"9.9.9.9\", \"is_vpn\": true,"
                        + " \"vpn\": {\"provider\": \"mullvad\", \"provider_name\": \"Mullvad\"},"
                        + " \"hosting\": {\"provider\": \"m247\", \"provider_name\": \"M247\"},"
                        + " \"dcproxy\": {\"provider\": \"brightdata\", \"provider_name\": \"Bright Data\"}}")));

        try (VPNDetection client = clientOn(http).build()) {
            Result result = client.lookup("9.9.9.9");
            assertEquals("Mullvad", result.vpn().orElseThrow().getProviderName());
            assertEquals("M247", result.hosting().orElseThrow().getProviderName());
            assertEquals("Bright Data", result.dcproxy().orElseThrow().getProviderName());
        }
    }

    // Each member of the corpus's bot through its typed getter, the lists in the order served.
    @Test
    void aServedBotIsReadMemberByMember() throws IOException {
        JsonNode c = lookupCase("paid-verified-bot");
        JsonNode want = c.get("expect").get("bot");
        String ip = c.get("body").get("ip").asText();
        StubHttpClient http = StubHttpClient.of(Map.of(ip, StubHttpClient.Route.ok(
                MAPPER.writeValueAsString(c.get("body")))));

        try (VPNDetection client = clientOn(http).build()) {
            Result result = client.lookup(ip);
            assertEquals(Optional.of(true), result.isBot());
            BotDetail bot = result.bot().orElseThrow();
            assertEquals(want.get("provider").asText(), bot.getProvider());
            assertEquals(want.get("provider_name").asText(), bot.getProviderName());
            assertEquals(strings(want.get("agents")), bot.getAgents());
            assertEquals(strings(want.get("categories")), bot.getCategories());
            assertEquals(want.get("verified").asBoolean(), bot.getVerified());
            assertEquals(want.get("identity").asText(), bot.getIdentity());
            assertEquals(want.get("verified_by").asText(), bot.getVerifiedBy());
            assertEquals(want.get("confidence").asText(), bot.getConfidence());
            assertEquals(LocalDate.parse(want.get("first_seen").asText()), bot.getFirstSeen());
            assertEquals(LocalDate.parse(want.get("last_seen").asText()), bot.getLastSeen());
        }

        JsonNode free = lookupCase("free-bot").get("body");
        http = StubHttpClient.of(Map.of(ip, StubHttpClient.Route.ok(MAPPER.writeValueAsString(free))));
        try (VPNDetection client = clientOn(http).build()) {
            Result result = client.lookup(ip);
            assertEquals(Optional.empty(), result.isBot(), "the free plan's is_bot is absent, never false");
            assertEquals(Optional.empty(), result.bot(), "the free plan's bot is absent, never empty");
        }
    }

    // Each member of the corpus's ISP proxy through its typed getter, and a free key's answer without either.
    @Test
    void aServedIspproxyIsReadMemberByMember() throws IOException {
        JsonNode c = lookupCase("max-full-shape");
        JsonNode want = c.get("expect").get("ispproxy");
        String ip = c.get("body").get("ip").asText();
        StubHttpClient http = StubHttpClient.of(Map.of(ip, StubHttpClient.Route.ok(
                MAPPER.writeValueAsString(c.get("body")))));

        try (VPNDetection client = clientOn(http).build()) {
            Result result = client.lookup(ip);
            assertEquals(Optional.of(true), result.isIspproxy());
            IspproxyDetail detail = result.ispproxy().orElseThrow();
            assertEquals(want.get("provider").asText(), detail.getProvider());
            assertEquals(want.get("provider_name").asText(), detail.getProviderName());
            assertEquals(LocalDate.parse(want.get("first_seen").asText()), detail.getFirstSeen());
            assertEquals(LocalDate.parse(want.get("last_seen").asText()), detail.getLastSeen());
            assertEquals(IspproxyDetail.ConfidenceEnum.MEDIUM, detail.getConfidence());
            assertEquals(want.get("confidence").asText(), detail.getConfidence().getValue());
        }

        for (String absent : List.of("required-only-not-vpn", "starter-vpn-hit", "free-location-asn")) {
            JsonNode body = lookupCase(absent).get("body");
            String address = body.get("ip").asText();
            http = StubHttpClient.of(Map.of(address, StubHttpClient.Route.ok(MAPPER.writeValueAsString(body))));
            try (VPNDetection client = clientOn(http).build()) {
                Result result = client.lookup(address);
                assertEquals(Optional.empty(), result.isIspproxy(), absent + ": is_ispproxy is absent, never false");
                assertEquals(Optional.empty(), result.ispproxy(), absent + ": ispproxy is absent, never empty");
            }
        }
    }

    // A confidence the SDK was not built with is handed back as served, and the answer reads.
    @Test
    void anIspproxyConfidenceThatIsNotOneOfTheThreeIsHandedBack() {
        StubHttpClient http = StubHttpClient.of(Map.of("9.9.9.9", StubHttpClient.Route.ok(
                "{\"ip\": \"9.9.9.9\", \"is_vpn\": true, \"is_ispproxy\": true, \"ispproxy\": {"
                + "\"provider\": \"\", \"provider_name\": \"\", \"first_seen\": \"2026-12-03\","
                + " \"last_seen\": \"2026-12-04\", \"confidence\": \"certain\"}}")));

        try (VPNDetection client = clientOn(http).build()) {
            IspproxyDetail detail = client.lookup("9.9.9.9").ispproxy().orElseThrow();

            assertEquals("certain", detail.getConfidence().getValue());
            assertFalse(detail.getConfidence().isKnown());
            assertEquals("", detail.getProvider(), "an unattributed address keeps its empty provider");
        }
    }

    // Without a user agent a lookup carries no query, and a batch body nothing beside its addresses.
    @Test
    void noUserAgentGoesOutWithALookupOrABatch() {
        String answer = "{\"ip\": \"%s\", \"is_vpn\": false}";
        StubHttpClient http = StubHttpClient.of(Map.of(
                "8.8.8.8", StubHttpClient.Route.ok(String.format(answer, "8.8.8.8")),
                "8.8.4.4", StubHttpClient.Route.ok(String.format(answer, "8.8.4.4")),
                "1.1.1.1", StubHttpClient.Route.ok(String.format(answer, "1.1.1.1")),
                "myip", StubHttpClient.Route.ok(String.format(answer, "8.8.8.8"))));
        try (VPNDetection client = clientOn(http).build()) {
            client.lookup("1.1.1.1");
            client.myIp();
            client.lookupBatch(List.of("8.8.8.8", "8.8.4.4"));
        }
        assertEquals(List.of(List.of("ips")), http.batchMembers);
        http.calls.forEach(call -> assertFalse(call.contains("?"), call + " carries a query"));
    }

    @Test
    void aCacheHitIssuesNoSecondRequest() {
        JsonNode c = batchCase("cache-hit-issues-no-second-request");
        StubHttpClient http = StubHttpClient.of(Map.of(
                "1.1.1.1", StubHttpClient.Route.ok("{\"ip\": \"1.1.1.1\", \"is_vpn\": false}")));

        try (VPNDetection client = clientOn(http).build()) {
            for (int i = 0; i < c.get("repeat").asInt(); i++) {
                client.lookupBatch(strings(c.get("input")));
            }
            assertEquals(c.get("expect").get("httpRequests").asInt(), http.calls.size());
        }
    }

    @Test
    void aLargeBatchIsSentInChunksOfAThousand() {
        JsonNode c = batchCase("chunks-of-one-thousand");
        Map<String, StubHttpClient.Route> routes = new HashMap<>();
        for (String ip : strings(c.get("input"))) {
            routes.put(ip, StubHttpClient.Route.ok("{\"ip\": \"" + ip + "\", \"is_vpn\": false}"));
        }
        StubHttpClient http = StubHttpClient.of(routes);

        try (VPNDetection client = clientOn(http).cacheEnabled(false).build()) {
            LinkedHashMap<String, BatchResult> got = client.lookupBatch(strings(c.get("input")));
            JsonNode expect = c.get("expect");

            assertEquals(expect.get("keyCount").asInt(), got.size());
            assertEquals(expect.get("httpRequests").asInt(), http.calls.size());
            for (String ip : strings(c.get("input"))) {
                assertEquals(ip, got.get(ip).orElseThrow().ip(), ip + " should be answered for itself");
            }
        }
    }

    @Test
    void anUncappedBatchIsChunkedRatherThanRefused() {
        JsonNode c = batchCase("uncapped-input-is-chunked");
        StubHttpClient http = StubHttpClient.echoing(Duration.ZERO);

        try (VPNDetection client = clientOn(http).cacheEnabled(false).build()) {
            LinkedHashMap<String, BatchResult> got = client.lookupBatch(strings(c.get("input")));
            JsonNode expect = c.get("expect");

            assertEquals(expect.get("keyCount").asInt(), got.size());
            assertEquals(expect.get("httpRequests").asInt(), http.calls.size());
            for (String ip : strings(c.get("input"))) {
                assertEquals(ip, got.get(ip).orElseThrow().ip(), ip + " should be answered for itself");
            }
        }
    }

    // A per-entry failure carries no headers, so its 429 can only be a spent quota, and a 500
    // is the server's; neither is retried per entry, because retries belong to the call and the
    // call succeeded.
    @Test
    void anEntryErrorIsClassifiedByItsStatus() {
        JsonNode c = batchCase("an-entry-error-is-classified-by-its-status");
        StubHttpClient http = StubHttpClient.of(Map.of(
                "1.1.1.1", StubHttpClient.Route.ok("{\"ip\": \"1.1.1.1\", \"is_vpn\": false}"),
                "8.8.8.8", new StubHttpClient.Route(429,
                        "{\"error\": \"overage cap reached; raise or remove it in Billing\"}",
                        Map.of()),
                "9.9.9.9", new StubHttpClient.Route(500, "{\"error\": \"lookup failed\"}", Map.of())));

        try (VPNDetection client = clientOn(http).retries(3).build()) {
            LinkedHashMap<String, BatchResult> got = client.lookupBatch(strings(c.get("input")));
            JsonNode expect = c.get("expect");

            assertEquals(strings(expect.get("keys")), new ArrayList<>(got.keySet()));
            expect.get("errorKinds").fields().forEachRemaining(entry -> {
                BatchResult answer = got.get(entry.getKey());
                assertFalse(answer.isSuccess(), entry.getKey() + " should carry its error");
                assertEquals(entry.getValue().asText(), wire(answer.error().orElseThrow().kind()),
                        entry.getKey());
            });
            assertEquals(expect.get("httpRequests").asInt(), http.calls.size());
        }
    }

    // The message of a capped answer's error: no figure, no plan.
    private static final String CAPPED_MESSAGE =
            "the organization's quota is used up; this answer has the basics";

    // A capped entry is that entry's error, with its answer as the result, as a failing address's
    // value is its error; the other entries are answered, the batch returns, nothing is retried.
    @Test
    void aCappedEntryIsThatEntrysError() throws IOException {
        JsonNode c = batchCase("a-capped-entry-is-that-entrys-error");
        StubHttpClient http = served(c);

        try (VPNDetection client = clientOn(http).retries(3).build()) {
            LinkedHashMap<String, BatchResult> got = client.lookupBatch(strings(c.get("input")));
            JsonNode expect = c.get("expect");

            assertEquals(strings(expect.get("keys")), new ArrayList<>(got.keySet()));
            assertEquals(strings(expect.get("errorKeys")),
                    got.entrySet().stream().filter(e -> !e.getValue().isSuccess()).map(Map.Entry::getKey).toList());
            expect.get("errorKinds").fields().forEachRemaining(entry -> {
                VPNDetectionException err = got.get(entry.getKey()).error().orElseThrow();
                assertEquals(entry.getValue().asText(), wire(err.kind()), entry.getKey());
                assertEquals(expect.get("errorRetryable").get(entry.getKey()).asBoolean(), err.retryable());
                assertEquals(expect.get("errorStatus").get(entry.getKey()).asInt(), err.statusCode().orElseThrow());
                assertEquals(CAPPED_MESSAGE, err.getMessage());
                assertEquals(expect.get("errorResultIp").get(entry.getKey()).asText(),
                        err.result().orElseThrow().ip());
                assertEquals(Optional.of(true), err.result().orElseThrow().capReached());
            });
            assertTrue(got.get("1.1.1.1").isSuccess(), "the entry that was not capped is answered");
            assertEquals(expect.get("httpRequests").asInt(), http.calls.size());
        }
    }

    // The cache holds a capped answer a minute, and every hit raises again, a batch entry's included.
    @Test
    void aCappedAnswerRaisesAgainFromTheCache() throws IOException {
        JsonNode c = batchCase("a-capped-answer-raises-again-from-cache");
        JsonNode expect = c.get("expect");
        String ip = strings(c.get("input")).get(0);
        java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong();
        StubHttpClient http = served(c);

        try (VPNDetection client = clientOn(http).cacheTicker(now::get).build()) {
            for (int call = 0; call < c.get("repeat").asInt(); call++) {
                VPNDetectionException err = assertThrows(VPNDetectionException.class, () -> client.lookup(ip));
                assertEquals(expect.get("errorKinds").get(ip).asText(), wire(err.kind()), "call " + call);
                assertEquals(ip, err.result().orElseThrow().ip(), "call " + call + ": the cached answer");
            }
            BatchResult entry = client.lookupBatch(List.of(ip)).get(ip);
            assertEquals(ErrorKind.QUOTA_EXCEEDED, entry.error().orElseThrow().kind(), "a cached batch entry");
            assertEquals(expect.get("httpRequests").asInt(), http.calls.size(), "every hit came from the cache");

            now.addAndGet(Duration.ofSeconds(expect.get("maxTtlSeconds").asLong()).minusMillis(1).toNanos());
            assertThrows(VPNDetectionException.class, () -> client.lookup(ip));
            assertEquals(1, http.calls.size(), "still cached a millisecond before the minute ends");
            now.addAndGet(Duration.ofMillis(1).toNanos());
            assertThrows(VPNDetectionException.class, () -> client.lookup(ip));
            assertEquals(2, http.calls.size(), "asked again once the minute ends");
        }
    }

    // A stub serving each address the body a batch case names under `served`.
    private static StubHttpClient served(JsonNode c) throws IOException {
        Map<String, StubHttpClient.Route> routes = new HashMap<>();
        for (Map.Entry<String, JsonNode> body : c.get("served").properties()) {
            routes.put(body.getKey(), StubHttpClient.Route.ok(MAPPER.writeValueAsString(body.getValue())));
        }
        return StubHttpClient.of(routes);
    }

    @Test
    void twoClientsNeverShareACachedAnswer() {
        StubHttpClient http = StubHttpClient.of(Map.of(
                "1.1.1.1", StubHttpClient.Route.ok("{\"ip\": \"1.1.1.1\", \"is_vpn\": false}")));

        try (VPNDetection a = clientOn(http).apiKey("key-a").build();
                VPNDetection b = clientOn(http).apiKey("key-b").build()) {
            a.lookup("1.1.1.1");
            b.lookup("1.1.1.1");
            // Two keys can be on different plans and so entitled to different fields; a shared
            // cache would serve one of them the other's shape.
            assertEquals(2, http.calls.size());
        }
    }

    @Test
    void cachingCanBeTurnedOff() {
        StubHttpClient http = StubHttpClient.of(Map.of(
                "1.1.1.1", StubHttpClient.Route.ok("{\"ip\": \"1.1.1.1\", \"is_vpn\": false}")));

        try (VPNDetection client = clientOn(http).cacheEnabled(false).build()) {
            client.lookup("1.1.1.1");
            client.lookup("1.1.1.1");
            assertEquals(2, http.calls.size());
        }
    }

    // The corpus spells a kind the way the wire does, which is the enum name in lower case.
    private static String wire(ErrorKind kind) {
        return kind.name().toLowerCase(Locale.ROOT);
    }

    private static VPNDetection.Builder clientOn(StubHttpClient http) {
        return VPNDetection.builder().httpClient(http);
    }

    private static JsonNode batchCase(String name) {
        for (JsonNode c : data.get("batch")) {
            if (c.get("name").asText().equals(name)) {
                return c;
            }
        }
        throw new IllegalArgumentException("no batch case named " + name);
    }

    private static JsonNode lookupCase(String name) {
        for (JsonNode c : data.get("lookup")) {
            if (c.get("name").asText().equals(name)) {
                return c;
            }
        }
        throw new IllegalArgumentException("no lookup case named " + name);
    }

    private static List<String> strings(JsonNode array) {
        List<String> out = new ArrayList<>();
        array.forEach(n -> out.add(n.asText()));
        return out;
    }

    private static List<String> names(JsonNode object) {
        List<String> names = new ArrayList<>();
        object.fieldNames().forEachRemaining(names::add);
        return names;
    }

    // A member as the wire would carry it, written and read back by the client's own mapper, so
    // only what the typed model holds survives and numbers compare as the corpus writes them.
    private static JsonNode tree(Object value) throws IOException {
        return MAPPER.readTree(MAPPER.writeValueAsString(value));
    }

    private static Iterable<JsonNode> orEmpty(JsonNode array) {
        return array == null ? List.of() : array;
    }

    // The corpus names members the way the wire does, so every claim it makes has to reach the
    // matching accessor. An unknown name is a corpus that grew a member this binding has not.
    private static Optional<?> member(Result r, String wire) {
        switch (wire) {
            case "is_vpn":
                return r.isVpn();
            case "is_hosting":
                return r.isHosting();
            case "is_relay":
                return r.isRelay();
            case "is_tor":
                return r.isTor();
            case "is_cdn":
                return r.isCdn();
            case "is_bot":
                return r.isBot();
            case "is_resproxy":
                return r.isResproxy();
            case "is_dcproxy":
                return r.isDcproxy();
            case "is_mobproxy":
                return r.isMobproxy();
            case "is_ispproxy":
                return r.isIspproxy();
            case "is_pubproxy":
                return r.isPubproxy();
            case "cap_reached":
                return r.capReached();
            case "vpn":
                return r.vpn();
            case "hosting":
                return r.hosting();
            case "relay":
                return r.relay();
            case "tor":
                return r.tor();
            case "cdn":
                return r.cdn();
            case "bot":
                return r.bot();
            case "resproxy":
                return r.resproxy();
            case "dcproxy":
                return r.dcproxy();
            case "mobproxy":
                return r.mobproxy();
            case "ispproxy":
                return r.ispproxy();
            case "pubproxy":
                return r.pubproxy();
            case "is_anycast":
                return r.isAnycast();
            case "is_carrier":
                return r.isCarrier();
            case "is_satellite":
                return r.isSatellite();
            case "is_ssh":
                return r.isSsh();
            case "is_smtp":
                return r.isSmtp();
            case "is_web":
                return r.isWeb();
            case "is_dns_resolver":
                return r.isDnsResolver();
            case "is_bittorrent":
                return r.isBittorrent();
            case "carrier":
                return r.carrier();
            case "satellite":
                return r.satellite();
            case "ssh":
                return r.ssh();
            case "smtp":
                return r.smtp();
            case "web":
                return r.web();
            case "dns_resolver":
                return r.dnsResolver();
            case "bittorrent":
                return r.bittorrent();
            case "location":
                return r.location();
            case "asn":
                return r.asn();
            case "company":
                return r.company();
            case "hostname":
                return r.hostname();
            case "abuse":
                return r.abuse();
            default:
                throw new IllegalArgumentException("the corpus names a member this SDK lacks: " + wire);
        }
    }

    private static Object emptyDetail(String wire) {
        try {
            return detailType(wire).getDeclaredConstructor().newInstance();
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Class<?> detailType(String wire) {
        switch (wire) {
            case "vpn":
                return VpnDetail.class;
            case "hosting":
            case "relay":
            case "tor":
            case "cdn":
                return ClassDetail.class;
            case "resproxy":
            case "dcproxy":
            case "mobproxy":
                return ProxyDetail.class;
            case "ispproxy":
                return IspproxyDetail.class;
            case "pubproxy":
                return PubproxyDetail.class;
            case "bot":
                return BotDetail.class;
            case "carrier":
                return CarrierDetail.class;
            case "satellite":
                return SatelliteDetail.class;
            case "ssh":
                return SshDetail.class;
            case "smtp":
                return SmtpDetail.class;
            case "dns_resolver":
                return DnsResolverDetail.class;
            case "bittorrent":
                return BitTorrentDetail.class;
            case "location":
                return Location.class;
            case "asn":
                return Asn.class;
            default:
                throw new IllegalArgumentException("not a detail object: " + wire);
        }
    }
}
