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
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/** A user agent no request can carry as it stands: half a surrogate pair. */
class AgentLimitsTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    // Only a caller's own code can hold a lone surrogate, which has no UTF-8: it goes as U+FFFD.
    @Test
    void anAgentHoldingALoneSurrogateGoesWithTheReplacementCharacter() throws IOException {
        String held = "\ud800 Googlebot/2.1 \udc00 \ud83d\ude00 \ud800";
        String sent = "\ufffd Googlebot/2.1 \ufffd \ud83d\ude00 \ufffd";
        try (Origin origin = new Origin(); VPNDetection client = origin.client()) {
            client.lookup("8.8.8.8", new LookupOptions().userAgent(held));
            client.myIp(new LookupOptions().userAgent(held));
            Map<String, BatchResult> batch = client.lookupBatch(List.of("1.1.1.1", "9.9.9.9"),
                    new BatchOptions().userAgent(held).userAgents(Map.of("9.9.9.9", "curl \udfff")));

            assertTrue(batch.get("1.1.1.1").isSuccess(), batch.get("1.1.1.1").toString());
            assertTrue(batch.get("9.9.9.9").isSuccess(), batch.get("9.9.9.9").toString());
            assertEquals(List.of(sent, sent, sent, "curl \ufffd"), origin.agents);
        }
    }

    // A local origin that answers every address asked about, and keeps the user agent sent with each.
    private static final class Origin implements AutoCloseable {
        final List<String> requests = new CopyOnWriteArrayList<>();
        final List<String> agents = new CopyOnWriteArrayList<>();
        private final HttpServer server =
                HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);

        Origin() throws IOException {
            server.createContext("/", exchange -> {
                String path = exchange.getRequestURI().getPath().substring(1);
                requests.add(path);
                String query = exchange.getRequestURI().getRawQuery();
                if (query != null) {
                    agents.add(URLDecoder.decode(query.substring("user_agent=".length()), StandardCharsets.UTF_8));
                }
                ObjectNode body;
                if (path.equals("batch")) {
                    JsonNode sent = MAPPER.readTree(exchange.getRequestBody().readAllBytes());
                    body = MAPPER.createObjectNode();
                    ObjectNode results = body.putObject("results");
                    body.putObject("errors");
                    List<String> ips = new ArrayList<>();
                    sent.get("ips").forEach(ip -> ips.add(ip.asText()));
                    for (String ip : ips) {
                        results.set(ip, answer(ip));
                        JsonNode agent = sent.path("user_agents").get(ip);
                        if (agent != null) {
                            agents.add(agent.asText());
                        }
                    }
                } else {
                    body = answer(path.equals("myip") ? "8.8.4.4" : path);
                }
                byte[] out = MAPPER.writeValueAsBytes(body);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, out.length);
                exchange.getResponseBody().write(out);
                exchange.close();
            });
            server.start();
        }

        private static ObjectNode answer(String ip) {
            ObjectNode answer = MAPPER.createObjectNode().put("ip", ip);
            for (String flag : List.of("is_bogon", "is_vpn", "is_tor", "is_relay")) {
                answer.put(flag, false);
            }
            return answer;
        }

        VPNDetection client() {
            return VPNDetection.builder().baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                    .retries(0).build();
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}
