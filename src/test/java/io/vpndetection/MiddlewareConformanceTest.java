package io.vpndetection;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.vpndetection.internal.ApiClient;
import io.vpndetection.middleware.Bound;
import io.vpndetection.middleware.Condition;
import io.vpndetection.middleware.Core;
import io.vpndetection.middleware.Lookup;
import io.vpndetection.middleware.Options;
import io.vpndetection.middleware.RequestView;
import io.vpndetection.middleware.Selectors;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The middleware half of the shared conformance corpus, which every framework middleware in every
 * language asserts.
 *
 * <p>The corpus is language-neutral JSON, so a bound arrives as an object with gte/gt/lte/lt keys
 * and an any-of as an array. Rebuilding them into the Java types here is what keeps the corpus
 * readable by twelve languages instead of carrying one language's spelling.
 */
class MiddlewareConformanceTest {
    private static final ObjectMapper MAPPER = ApiClient.createDefaultObjectMapper();
    private static final Set<String> BOUND_KEYS = Set.of("gte", "gt", "lte", "lt");
    private static JsonNode lookup;
    private static JsonNode middleware;

    @BeforeAll
    static void loadCorpus() throws IOException {
        JsonNode corpus = MAPPER.readTree(Path.of("testdata", "testdata.json").toFile());
        lookup = corpus.get("lookup");
        middleware = corpus.get("middleware");
    }

    @Test
    void corpusConditions() throws IOException {
        List<Executable> cases = new ArrayList<>();
        for (JsonNode c : middleware.get("conditions")) {
            String why = c.get("name").asText() + ": " + c.get("why").asText();
            Result result = resultFor(c);
            List<Map<String, Object>> conditions = toConditions(c.get("condition"));

            cases.add(() -> assertEquals(c.get("expect").get("blocked").asBoolean(),
                    Condition.matches(conditions, result), why));

            List<String> missing = new ArrayList<>(Condition.missingMembers(conditions, result));
            List<String> want = new ArrayList<>();
            c.get("expect").get("missing").forEach(n -> want.add(n.asText()));
            Collections.sort(missing);
            Collections.sort(want);
            cases.add(() -> assertEquals(want, missing, why));
        }
        assertAll(cases);
    }

    // Each alternative of an any-of is walked, and a detail object served as {} comes back holding an
    // empty list, which is still a false flag's: nothing inside it is missing.
    @Test
    void aPlanGapIsFoundInAnyAlternativeAndNeverInsideAnEmptyObject() throws IOException {
        Result free = resultFor(MAPPER.createObjectNode().set("body", answer("free-location-asn")));
        assertEquals(List.of("asn.type", "location.city"), Condition.missingMembers(toConditions(MAPPER.readTree(
                "{\"asn\": [{\"asn\": 9009}, {\"type\": \"hosting\"}], \"location\": {\"city\": \"Vienna\"}}")),
                free));

        Result nothingFound = resultFor(MAPPER.createObjectNode().set("body", answer("max-nothing-found")));
        assertEquals(List.of(), Condition.missingMembers(toConditions(MAPPER.readTree(
                "{\"pubproxy\": {\"provider\": \"x\"}, \"vpn\": {\"confidence\": \"high\"}}")),
                nothingFound));
    }

    // A condition is written in the shape of a result, so it reaches every member an answer serves:
    // each new flag and detail, the company, abuse contact and hostname, matched and never reported
    // missing.
    @Test
    void aConditionReachesEveryMemberAnAnswerServes() throws IOException {
        String[][] rows = {
            {"paid-carrier-ssh-smtp-bittorrent", "{\"is_carrier\":true}"},
            {"paid-carrier-ssh-smtp-bittorrent", "{\"carrier\":{\"mcc\":\"310\"}}"},
            {"paid-carrier-ssh-smtp-bittorrent", "{\"ssh\":{\"port\":{\"gte\":22}}}"},
            {"paid-carrier-ssh-smtp-bittorrent", "{\"is_smtp\":true,\"smtp\":{\"port\":25}}"},
            {"paid-carrier-ssh-smtp-bittorrent", "{\"bittorrent\":{\"verified\":true}}"},
            {"paid-carrier-ssh-smtp-bittorrent", "{\"company\":{\"name\":\"t-mobile usa, inc.\"}}"},
            {"paid-carrier-ssh-smtp-bittorrent", "{\"abuse\":{\"email\":\"abuse@t-mobile.com\"}}"},
            {"paid-anycast-web-dns-resolver", "{\"is_anycast\":true,\"is_web\":true}"},
            {"paid-anycast-web-dns-resolver", "{\"dns_resolver\":{\"port\":53}}"},
            {"paid-satellite", "{\"is_satellite\":true}"},
            {"free-anycast-hostname", "{\"hostname\":[\"dns.google\",\"one.one.one.one\"]}"},
            {"paid-verified-bot", "{\"is_bot\":true}"},
            {"paid-verified-bot", "{\"bot\":{\"verified\":true}}"},
            {"max-full-shape", "{\"is_ispproxy\":true}"},
            {"max-full-shape", "{\"ispproxy\":{\"confidence\":[\"medium\",\"high\"]}}"},
            {"max-full-shape", "{\"ispproxy\":{\"provider\":\"brightdata\",\"last_seen\":\"2026-09-02\"}}"},
        };
        JsonNode lookups = MAPPER.readTree(Path.of("testdata", "testdata.json").toFile()).get("lookup");
        for (String[] row : rows) {
            JsonNode found = null;
            for (JsonNode c : lookups) {
                if (c.get("name").asText().equals(row[0])) {
                    found = c;
                }
            }
            Result result = resultFor(found);
            List<Map<String, Object>> conditions = toConditions(MAPPER.readTree(row[1]));
            String why = row[0] + ": " + row[1];
            assertEquals(List.of(), Condition.missingMembers(conditions, result), why);
            assertTrue(Condition.matches(conditions, result), why);
        }
    }

    // Public peers, so neither answer is a bogon's local one and passes vacuously.
    @Test
    void aConditionOnIsBotBlocksABotAndPassesAnyoneElse() throws IOException {
        JsonNode bot = null;
        for (JsonNode c : MAPPER.readTree(Path.of("testdata", "testdata.json").toFile()).get("lookup")) {
            if (c.get("name").asText().equals("paid-verified-bot")) {
                bot = c.get("body");
            }
        }
        ObjectNode human = bot.deepCopy();
        human.put("ip", "98.97.1.1").put("is_bot", false).putObject("bot");
        StubHttpClient http = StubHttpClient.of(Map.of(
                "66.249.66.1", StubHttpClient.Route.ok(MAPPER.writeValueAsString(bot)),
                "98.97.1.1", StubHttpClient.Route.ok(MAPPER.writeValueAsString(human))));

        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            Core<String> core = new Core<>(new Options<String>().client(client)
                    .blockCondition(Map.of("is_bot", true)), request -> request);
            Lookup blocked = core.evaluate("66.249.66.1");
            Lookup passed = core.evaluate("98.97.1.1");

            assertTrue(blocked.isBlocked(), "a served bot answer is blocked");
            assertEquals(Optional.of(true), blocked.result().orElseThrow().isBot());
            assertFalse(passed.isBlocked(), "an answer with is_bot false passes");
            assertEquals(Optional.of(false), passed.result().orElseThrow().isBot());
            assertEquals(2, http.calls.size(), "both answers were served, neither answered locally");
        }
    }

    // The agent travels in the lookup's URL, where a long one made the URL too long: the lookup
    // failed, and a request the condition refuses passed.
    @Test
    void corpusCutsALongUserAgentToWhatTheApiReads() throws IOException {
        JsonNode c = middleware.get("longAgent");
        String ip = c.get("ip").asText();
        String body = MAPPER.writeValueAsString(MAPPER.createObjectNode().put("ip", ip).put("is_vpn", true));
        for (JsonNode a : c.get("agents")) {
            String agent = a.get("prefix").asText() + a.get("repeat").asText().repeat(a.get("times").asInt());
            StubHttpClient http = StubHttpClient.of(Map.of(ip, StubHttpClient.Route.ok(body)));
            try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build()) {
                Core<String> core = new Core<>(new Options<String>().client(client).allowBots(true)
                        .blockCondition(toConditions(c.get("condition"))).onWarn(message -> { }),
                        request -> ip, request -> agent);

                Lookup looked = core.evaluate("request");

                assertEquals(c.get("expect").get("blocked").asBoolean(), looked.isBlocked(), a.toString());
                assertEquals(c.get("expect").get("requests").asInt(), http.calls.size(), a.toString());
                String query = URI.create(http.calls.get(0)).getRawQuery();
                String sent = URLDecoder.decode(query.substring("user_agent=".length()), StandardCharsets.UTF_8);
                assertEquals(a.get("sentBytes").asInt(), sent.getBytes(StandardCharsets.UTF_8).length);
                assertTrue(agent.startsWith(sent), "the sent agent is the start of the request's");
            }
        }
    }

    // A visitor who writes the header the selector reads can name a new private address on every
    // request, so the warning about one is kept by its kind, not by its text.
    @Test
    void corpusWarnsOfANonPublicAddressOnce() {
        JsonNode c = middleware.get("bogonWarning");
        int expected = c.get("warnings").asInt();
        StubHttpClient http = StubHttpClient.of(Map.of(
                "8.8.8.8", StubHttpClient.Route.ok("{\"ip\": \"8.8.8.8\", \"is_vpn\": false}")));
        List<String> warnings = new ArrayList<>();
        Selectors<String> selectors = new Selectors<>(ip -> new RequestView(name -> ip, () -> null));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).build()) {
            Core<String> core = new Core<>(new Options<String>().client(client)
                    .ipSelector(selectors.header("X-Real-IP"))
                    .blockCondition(Map.of("is_hosting", true))
                    .onWarn(warnings::add), request -> null);
            for (JsonNode ip : c.get("ips")) {
                core.evaluate(ip.asText());
            }

            assertEquals(expected, warnings.size(), warnings.toString());
            assertTrue(warnings.get(0).contains(c.get("ips").get(0).asText()), warnings.get(0));
            assertEquals(List.of(), http.calls, "no lookup is sent for an address that is not public");

            core.evaluate("8.8.8.8");

            assertEquals(expected + 1, warnings.size(), warnings.toString());
            assertTrue(warnings.get(expected).contains("is_hosting"), warnings.get(expected));
        }
    }

    // Whoever writes the header writes the zone too, and it can be any text.
    @Test
    void corpusWarnsOfAZonedAddressWithoutItsZone() {
        JsonNode zoned = middleware.get("bogonWarning").get("zoned");
        String ip = zoned.get("ip").asText();
        List<String> warnings = new ArrayList<>();
        try (VPNDetection client = VPNDetection.builder().httpClient(StubHttpClient.of(Map.of())).build()) {
            Core<String> core = new Core<>(new Options<String>().client(client).onWarn(warnings::add),
                    request -> ip);

            core.evaluate("request");

            assertEquals(1, warnings.size(), warnings.toString());
            assertTrue(warnings.get(0).contains(zoned.get("names").asText() + ", which is not"), warnings.get(0));
            assertFalse(warnings.get(0).contains(ip.substring(ip.indexOf('%') + 1)), warnings.get(0));
            assertFalse(warnings.get(0).contains("%"), warnings.get(0));
        }
    }

    // A capped lookup is a failed lookup: the client raised quota_exceeded, so nothing is attached and
    // no condition is evaluated. The request passes unless failClosed refuses it, as any failed one.
    @Test
    void aCappedLookupFailsOpenWithNothingAttachedAndFailClosedRefusesIt() throws IOException {
        JsonNode capped = middleware.get("capped");
        JsonNode body = capped.get("body");
        String ip = body.get("ip").asText();
        JsonNode expect = capped.get("expect");
        List<Map<String, Object>> condition = toConditions(capped.get("condition"));

        for (boolean failClosed : new boolean[] {false, true}) {
            StubHttpClient http = StubHttpClient.of(Map.of(
                    ip, StubHttpClient.Route.ok(MAPPER.writeValueAsString(body))));
            try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build()) {
                // A condition on a member the basics lack would be a plan gap if it were evaluated, and
                // onMissingField THROW makes that loud, so a core that evaluated it would throw.
                Core<String> core = new Core<>(new Options<String>().client(client).blockCondition(condition)
                        .failClosed(failClosed).onMissingField(Options.OnMissingField.THROW), request -> request);

                Lookup looked = core.evaluate(ip);

                String why = "failClosed " + failClosed;
                assertEquals(expect.get(failClosed ? "failClosed" : "failOpen").get("passes").asBoolean(),
                        !looked.isBlocked(), why);
                assertTrue(looked.result().isEmpty(), why + ": nothing is attached");
                assertEquals(ErrorKind.QUOTA_EXCEEDED, looked.error().orElseThrow().kind(), why);
                assertEquals(200, looked.error().orElseThrow().statusCode().orElseThrow(), why);
                assertTrue(looked.error().orElseThrow().result().isEmpty(), why + ": the answer is not attached");
                assertEquals(1, http.calls.size(), why);
            }
        }
    }

    // A key past its quota is a 429 with no answer: the same failed lookup as a capped one, with the
    // status the API sent.
    @Test
    void aSpentQuotaFailsOpenWithNothingAttachedAndFailClosedRefusesIt() throws IOException {
        JsonNode spent = middleware.get("quotaSpent");
        int status = spent.get("status").asInt();
        Map<String, String> headers = new LinkedHashMap<>();
        spent.get("headers").fields().forEachRemaining(e -> headers.put(e.getKey(), e.getValue().asText()));
        String ip = "66.249.66.1";
        JsonNode expect = spent.get("expect");
        List<Map<String, Object>> condition = toConditions(spent.get("condition"));

        for (boolean failClosed : new boolean[] {false, true}) {
            StubHttpClient http = StubHttpClient.of(Map.of(ip, new StubHttpClient.Route(
                    status, MAPPER.writeValueAsString(spent.get("body")), headers)));
            try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").build()) {
                Core<String> core = new Core<>(new Options<String>().client(client).blockCondition(condition)
                        .failClosed(failClosed).onMissingField(Options.OnMissingField.THROW), request -> request);

                Lookup looked = core.evaluate(ip);

                String why = "failClosed " + failClosed;
                assertEquals(expect.get(failClosed ? "failClosed" : "failOpen").get("passes").asBoolean(),
                        !looked.isBlocked(), why);
                assertTrue(looked.result().isEmpty(), why + ": nothing is attached");
                assertEquals(ErrorKind.QUOTA_EXCEEDED, looked.error().orElseThrow().kind(), why);
                assertEquals(status, looked.error().orElseThrow().statusCode().orElseThrow(), why);
                assertTrue(looked.error().orElseThrow().result().isEmpty(), why);
                assertEquals(1, http.calls.size(), why + ": a spent quota is never retried");
            }
        }
    }

    @Test
    void corpusRefusesAConditionThatConstrainsNothing() {
        for (JsonNode c : middleware.get("invalidConditions")) {
            String why = c.get("name").asText() + ": " + c.get("why").asText();
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> Condition.validate(toConditions(c.get("condition"))), why);
            assertTrue(e.getMessage().contains("constrains nothing"), why);
        }
    }

    // Every comparison with NaN is false, so Bound.gte(NaN) held for every answer carrying the member and
    // blocked every request from a public peer, and Bound.lt(NaN) never matched: both are refused when
    // the middleware is built, by the member's path.
    @Test
    void aBoundWithANaNLimitIsRefusedWhenTheMiddlewareIsBuilt() throws IOException {
        double nan = Double.NaN;
        List<Map.Entry<String, Bound>> ways = List.of(
                Map.entry("gte", Bound.gte(nan)),
                Map.entry("gt", Bound.gt(nan)),
                Map.entry("lte", Bound.lte(nan)),
                Map.entry("lt", Bound.lt(nan)),
                Map.entry("gte", Bound.gte(1).andGte(nan)),
                Map.entry("gt", Bound.gte(1).andGt(nan)),
                Map.entry("lte", Bound.gte(1).andLte(nan)),
                Map.entry("lt", Bound.gte(1).andLt(nan)));
        JsonNode body = answer("free-location-asn");
        String ip = body.get("ip").asText();
        StubHttpClient http = StubHttpClient.of(Map.of(ip, StubHttpClient.Route.ok(MAPPER.writeValueAsString(body))));
        try (VPNDetection client = VPNDetection.builder().httpClient(http).apiKey("k").cacheEnabled(false)
                .retries(0).build()) {
            for (Map.Entry<String, Bound> built : ways) {
                IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                        () -> new Core<>(new Options<String>().client(client)
                                .blockCondition(Map.of("asn", Map.of("asn", built.getValue()))),
                                request -> ip), built.toString());
                assertTrue(refused.getMessage().contains("asn.asn"), refused.getMessage());
                assertTrue(refused.getMessage().contains(built.getKey() + " limit is NaN"), refused.getMessage());
            }

            // An any-of, and a second condition in the list, are walked too.
            List<Map<String, Object>> inAnyOf = List.of(Map.of("is_vpn", true),
                    Map.of("asn", Map.of("asn", List.of(Bound.gte(5), Bound.lt(nan)))));
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> new Core<>(new Options<String>().client(client).blockCondition(inAnyOf),
                            request -> ip));
            assertTrue(refused.getMessage().contains("asn.asn"), refused.getMessage());

            // An infinite limit is a number and stays one: it matches every answer, or none.
            Bound everyAnswer = Bound.gte(Double.NEGATIVE_INFINITY).andLt(Double.POSITIVE_INFINITY);
            for (Map.Entry<Bound, Boolean> limit : Map.of(everyAnswer, true, Bound.gte(99999), false).entrySet()) {
                Core<String> core = new Core<>(new Options<String>().client(client)
                        .blockCondition(Map.of("asn", Map.of("asn", limit.getKey()))), request -> ip);
                assertEquals(limit.getValue(), core.evaluate("request").isBlocked(), limit.getKey().toString());
            }
        }
    }

    // A bound written as a plain map reads as a nested condition on a member named gte under a number,
    // which no answer holds: it built, never blocked and warned nothing.
    @Test
    void aBoundWrittenAsAPlainMapIsRefusedWhenTheMiddlewareIsBuilt() throws IOException {
        JsonNode body = answer("free-location-asn");
        String ip = body.get("ip").asText();
        try (VPNDetection client = serving(ip, body)) {
            for (Map<String, Object> written : List.<Map<String, Object>>of(Map.of("gte", 5), Map.of("gt", 5),
                    Map.of("lte", 5), Map.of("lt", 5), Map.of("gte", 1, "lt", 100))) {
                IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                        () -> new Core<>(new Options<String>().client(client)
                                .blockCondition(Map.of("asn", Map.of("asn", written))),
                                request -> ip), written.toString());
                assertTrue(refused.getMessage().contains("asn.asn"), refused.getMessage());
                assertTrue(refused.getMessage().contains("Bound.gte"), refused.getMessage());
            }

            // One alternative of an any-of, in a second condition of the list, is walked too.
            List<Map<String, Object>> inAnyOf = List.of(Map.of("is_vpn", true),
                    Map.of("web", Map.of("port", List.of(80, Map.of("gte", 8000)))));
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> new Core<>(new Options<String>().client(client).blockCondition(inAnyOf),
                            request -> ip));
            assertTrue(refused.getMessage().contains("web.port"), refused.getMessage());

            // The Bound the message points at matches what the map never did.
            Core<String> core = new Core<>(new Options<String>().client(client)
                    .blockCondition(Map.of("asn", Map.of("asn", Bound.gte(5)))), request -> ip);
            assertTrue(core.evaluate("request").isBlocked());
        }
    }

    // A number, a string or a flag holds no members, so a nested condition inside one can never match:
    // its terms are reported by their paths, as a member the plan does not serve is. So is a member a
    // populated object lacks.
    @Test
    void aNestedConditionInsideAScalarMemberIsReportedByItsPath() throws IOException {
        ObjectNode body = (ObjectNode) answer("free-key-full-answer").deepCopy();
        body.put("ip", "8.8.8.8");
        Map<String, Map<String, Object>> nested = Map.of(
                "asn.asn.foo", Map.of("asn", Map.of("asn", Map.of("foo", 5))),
                "ip.foo", Map.of("ip", Map.of("foo", "x")),
                "is_vpn.provider", Map.of("is_vpn", Map.of("provider", "nordvpn")));
        try (VPNDetection client = serving("8.8.8.8", body)) {
            for (Map.Entry<String, Map<String, Object>> condition : nested.entrySet()) {
                List<String> warnings = new ArrayList<>();
                Core<String> core = new Core<>(new Options<String>().client(client)
                        .blockCondition(condition.getValue()).onWarn(warnings::add), request -> "8.8.8.8");
                assertFalse(core.evaluate("request").isBlocked(), condition.getKey());
                assertEquals(1, warnings.size(), condition.getKey() + " " + warnings);
                assertTrue(warnings.get(0).contains("names " + condition.getKey() + ","), warnings.get(0));

                Core<String> throwing = new Core<>(new Options<String>().client(client)
                        .blockCondition(condition.getValue())
                        .onMissingField(Options.OnMissingField.THROW), request -> "8.8.8.8");
                assertThrows(IllegalStateException.class, () -> throwing.evaluate("request"), condition.getKey());
            }

            List<String> warnings = new ArrayList<>();
            Core<String> core = new Core<>(new Options<String>().client(client).onWarn(warnings::add)
                    .blockCondition(Map.of("vpn", Map.of("no_such_member", "x"))), request -> "8.8.8.8");
            assertFalse(core.evaluate("request").isBlocked());
            assertEquals(1, warnings.size(), warnings.toString());
            assertTrue(warnings.get(0).contains("names vpn.no_such_member,"), warnings.get(0));
        }
    }

    private static VPNDetection serving(String ip, JsonNode body) throws IOException {
        StubHttpClient http = StubHttpClient.of(Map.of(ip, StubHttpClient.Route.ok(MAPPER.writeValueAsString(body))));
        return VPNDetection.builder().httpClient(http).apiKey("k").cacheEnabled(false).retries(0).build();
    }

    private static JsonNode answer(String name) {
        for (JsonNode c : lookup) {
            if (name.equals(c.get("name").asText())) {
                return c.get("body");
            }
        }
        throw new AssertionError("no " + name + " in the corpus's lookup cases");
    }

    private static Result resultFor(JsonNode c) throws IOException {
        if (c.has("bogon")) {
            // Answered locally, so this needs no transport and pins the synthesized shape rather
            // than a fixture's idea of it.
            try (VPNDetection client =
                    VPNDetection.builder().httpClient(StubHttpClient.of(Map.of())).build()) {
                return client.lookup(c.get("bogon").asText());
            }
        }
        String ip = c.get("body").get("ip").asText();
        StubHttpClient http = StubHttpClient.of(
                Map.of(ip, StubHttpClient.Route.ok(MAPPER.writeValueAsString(c.get("body")))));
        try (VPNDetection client =
                VPNDetection.builder().httpClient(http).cacheEnabled(false).retries(0).build()) {
            return client.lookup(ip);
        }
    }

    private static List<Map<String, Object>> toConditions(JsonNode raw) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (raw.isArray()) {
            raw.forEach(entry -> out.add(toCondition(entry)));
        } else {
            out.add(toCondition(raw));
        }
        return out;
    }

    private static Map<String, Object> toCondition(JsonNode raw) {
        Map<String, Object> out = new LinkedHashMap<>();
        raw.fields().forEachRemaining(e -> out.put(e.getKey(), toValue(e.getValue())));
        return out;
    }

    private static Object toValue(JsonNode raw) {
        if (raw.isArray()) {
            List<Object> any = new ArrayList<>();
            raw.forEach(entry -> any.add(toValue(entry)));
            return any;
        }
        if (raw.isObject()) {
            if (isBound(raw)) {
                Bound bound = null;
                var names = raw.fieldNames();
                while (names.hasNext()) {
                    String key = names.next();
                    double value = raw.get(key).asDouble();
                    bound = switch (key) {
                        case "gte" -> bound == null ? Bound.gte(value) : bound.andGte(value);
                        case "gt" -> bound == null ? Bound.gt(value) : bound.andGt(value);
                        case "lte" -> bound == null ? Bound.lte(value) : bound.andLte(value);
                        default -> bound == null ? Bound.lt(value) : bound.andLt(value);
                    };
                }
                return bound;
            }
            return toCondition(raw);
        }
        if (raw.isBoolean()) {
            return raw.asBoolean();
        }
        if (raw.isNumber()) {
            return raw.numberValue();
        }
        if (raw.isNull()) {
            return null;
        }
        return raw.asText();
    }

    private static boolean isBound(JsonNode raw) {
        if (raw.isEmpty()) {
            return false;
        }
        var names = raw.fieldNames();
        while (names.hasNext()) {
            if (!BOUND_KEYS.contains(names.next())) {
                return false;
            }
        }
        return true;
    }
}
