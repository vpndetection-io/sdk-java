package io.vpndetection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/**
 * {@code POST /batch} refuses a body past 3 MB whole, so no request may pass it: a few very long
 * lines must not fail the addresses sent beside them.
 */
class BatchBytesTest {
    private static final int LIMIT = 3 * 1024 * 1024;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void overLongLinesDoNotFailTheAddressesSentWithThem() throws IOException {
        List<String> good = IntStream.range(0, 600).mapToObj(BatchBytesTest::address).toList();
        List<String> junk = junk(400);
        List<String> asked = new ArrayList<>(junk);
        asked.addAll(good);

        try (Api api = new Api(); VPNDetection client = api.client()) {
            Map<String, BatchResult> answers = client.lookupBatch(asked);

            assertEquals(600, good.stream().filter(ip -> answers.get(ip).isSuccess()).count());
            for (String line : junk) {
                assertEquals(400, answers.get(line).error().orElseThrow().statusCode().orElseThrow());
            }
            api.assertWithinTheLimit();
            assertEquals(2, api.sizes.size());
            assertEquals(asked, new ArrayList<>(answers.keySet()));
        }
    }

    @Test
    void anEntryTooLongForAnyRequestFailsAlone() throws IOException {
        String huge = "x".repeat(3_200_000);

        try (Api api = new Api(); VPNDetection client = api.client()) {
            Map<String, BatchResult> answers = client.lookupBatch(List.of(address(0), huge, address(1)));

            assertTrue(answers.get(address(0)).isSuccess(), answers.get(address(0)).toString());
            assertTrue(answers.get(address(1)).isSuccess(), answers.get(address(1)).toString());
            VPNDetectionException refused = answers.get(huge).error().orElseThrow();
            assertEquals(413, refused.statusCode().orElseThrow());
            assertEquals(ErrorKind.BAD_REQUEST, refused.kind());
            assertEquals(3, api.sizes.size());
        }
    }

    // The answer is keyed by each address as sent, and Jackson refuses a name past 50,000 characters
    // unless told otherwise.
    @Test
    void aLineTooLongForAMemberNameFailsAloneToo() throws IOException {
        String line = "x".repeat(60_000);

        try (Api api = new Api(); VPNDetection client = api.client()) {
            Map<String, BatchResult> answers = client.lookupBatch(List.of(address(0), line, address(1)));

            assertTrue(answers.get(address(0)).isSuccess(), answers.get(address(0)).toString());
            assertTrue(answers.get(address(1)).isSuccess(), answers.get(address(1)).toString());
            assertEquals(400, answers.get(line).error().orElseThrow().statusCode().orElseThrow());
            assertEquals(1, api.sizes.size());
        }
    }

    // An agent is sent beside its address, and JSON writes `"` as two bytes and `é` as two: counted
    // as one each, these would all go in one request past the limit.
    @Test
    void agentsAndEscapingCountTowardTheLimit() throws IOException {
        for (String repeated : List.of("\"", "é")) {
            List<String> ips = IntStream.range(0, 900).mapToObj(BatchBytesTest::address).toList();
            Map<String, String> agents = ips.stream()
                    .collect(Collectors.toMap(ip -> ip, ip -> repeated.repeat(2_000), (a, b) -> a, LinkedHashMap::new));

            try (Api api = new Api(); VPNDetection client = api.client()) {
                Map<String, BatchResult> answers = client.lookupBatch(ips, new BatchOptions().userAgents(agents));

                assertEquals(900, ips.stream().filter(ip -> answers.get(ip).isSuccess()).count(), repeated);
                api.assertWithinTheLimit();
                assertEquals(2, api.sizes.size(), repeated);
            }
        }
    }

    // A request is cut by its bytes only where the next entry would not fit, so each but the last is
    // close to full.
    @Test
    void aRequestIsCutOnlyWhereTheNextEntryWouldNotFit() throws IOException {
        try (Api api = new Api(); VPNDetection client = api.client()) {
            client.lookupBatch(junk(800), new BatchOptions().concurrency(1));

            assertEquals(3, api.sizes.size());
            for (int size : api.sizes.subList(0, 2)) {
                assertTrue(size <= LIMIT && size > LIMIT - 9_010, "a request of " + size + " bytes");
            }
        }
    }

    private static String address(int i) {
        return "1.1." + i / 250 + "." + (i % 250 + 1);
    }

    private static List<String> junk(int lines) {
        return IntStream.range(0, lines).mapToObj(i -> ("junk" + i + "-" + "x".repeat(9_000)).substring(0, 9_000))
                .toList();
    }

    // Answers as the API does: 413 past its limit, else a result for each address and a 400 entry
    // for anything else.
    private static final class Api implements AutoCloseable {
        final List<Integer> sizes = new CopyOnWriteArrayList<>();
        private final HttpServer server;

        Api() throws IOException {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.createContext("/", exchange -> {
                byte[] body = exchange.getRequestBody().readAllBytes();
                sizes.add(body.length);
                int status = body.length > LIMIT ? 413 : 200;
                byte[] answer = (status == 413 ? "{\"error\": \"request body too large\"}" : answer(body))
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(status, answer.length);
                exchange.getResponseBody().write(answer);
                exchange.close();
            });
            server.start();
        }

        VPNDetection client() {
            return VPNDetection.builder().baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                    .retries(0).build();
        }

        void assertWithinTheLimit() {
            for (int size : sizes) {
                assertTrue(size <= LIMIT, "a request of " + size + " bytes");
            }
        }

        private static String answer(byte[] body) throws IOException {
            ObjectNode results = MAPPER.createObjectNode();
            ObjectNode errors = MAPPER.createObjectNode();
            for (JsonNode ip : MAPPER.readTree(body).get("ips")) {
                String asked = ip.asText();
                if (asked.startsWith("1.1.")) {
                    results.putObject(asked).put("ip", asked).put("is_vpn", false);
                } else {
                    errors.putObject(asked).put("status", 400).put("error", "not an IP address");
                }
            }
            ObjectNode answer = MAPPER.createObjectNode();
            answer.set("results", results);
            answer.set("errors", errors);
            return answer.toString();
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}
