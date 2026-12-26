package io.vpndetection.middleware;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import io.vpndetection.VPNDetection;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A middleware built with no key warns once, when it is built, and still works. An unset environment
 * variable reads as no key, and without this a site runs on the basic members alone and never knows.
 */
class MissingKeyWarningTest {
    private static final String PEER = "146.70.116.130";

    private HttpServer server;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            byte[] body = ("{\"ip\":\"" + PEER + "\"}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void corpusWarnsOnceWhenBuiltWithNoKeyOrABlankOne() throws IOException {
        JsonNode noKey = noKey();
        for (JsonNode key : noKey.get("keys")) {
            List<String> warnings = new ArrayList<>();
            Core<String> core = new Core<>(options().apiKey(key.isNull() ? null : key.asText())
                    .onWarn(warnings::add), request -> PEER);

            assertEquals(noKey.get("warnings").asInt(), warnings.size(), key + " " + warnings);
            String line = warnings.get(0);
            assertTrue(line.contains(noKey.get("names").asText()), line);
            assertTrue(line.contains("Options.apiKey"), line);
            assertTrue(line.contains("vpndetection.api-key"), "what a Spring Boot app sets: " + line);
            assertTrue(line.contains("https://app.vpndetection.io"), line);
            assertTrue(line.contains("may never match"), line);
            assertFalse(line.chars().anyMatch(Character::isDigit), "no figure: " + line);

            for (int request = 0; request < 2; request++) {
                assertTrue(core.evaluate("request").result().isPresent(), "it still looks addresses up");
            }
            assertEquals(noKey.get("warnings").asInt(), warnings.size(), "and says nothing more");
        }
    }

    @Test
    void aKeyOrAClientOfTheCallersWarnsOfNothing() {
        List<String> warnings = new ArrayList<>();

        new Core<>(options().apiKey("k").onWarn(warnings::add), request -> PEER);
        try (VPNDetection client = VPNDetection.create()) {
            new Core<>(options().client(client).onWarn(warnings::add), request -> PEER);
        }

        assertEquals(List.of(), warnings);
    }

    @Test
    void theWarningIsLoggedWhenTheCallerNamedNowhereForWarnings() {
        List<LogRecord> records = new CopyOnWriteArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                records.add(record);
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger logger = Logger.getLogger("io.vpndetection");
        logger.addHandler(handler);
        try {
            new Core<>(options(), request -> PEER);
        } finally {
            logger.removeHandler(handler);
        }

        assertEquals(1, records.size());
        assertEquals(Level.WARNING, records.get(0).getLevel());
        assertTrue(records.get(0).getMessage().contains("no API key"), records.get(0).getMessage());
    }

    private Options<String> options() {
        return new Options<String>().baseUrl("http://127.0.0.1:" + server.getAddress().getPort());
    }

    private static JsonNode noKey() throws IOException {
        return new ObjectMapper().readTree(Path.of("testdata", "testdata.json").toFile())
                .get("middleware").get("noKey");
    }
}
