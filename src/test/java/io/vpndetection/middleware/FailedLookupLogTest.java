package io.vpndetection.middleware;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import io.vpndetection.ErrorKind;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A lookup that fails lets the request through, so each failure that a site should hear of writes one
 * line a minute naming its kind: a refused key at ERROR level, a failure that passes by itself as a
 * warning, a bad request nowhere unless it is a 404. The clock the spacing runs on is moved rather than waited on.
 */
class FailedLookupLogTest {
    private static final JsonNode FAILED = section("failedLookups");
    private static final List<String> PEERS = List.of("1.1.1.1", "9.9.9.9", "8.8.8.8", "45.83.91.1");

    private final List<LogRecord> records = new CopyOnWriteArrayList<>();
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            records.add(record);
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };
    private final Logger logger = Logger.getLogger("io.vpndetection");
    private HttpServer server;

    // What every address is answered with: one of the corpus's cases.
    private volatile JsonNode answer;

    @BeforeEach
    void start() throws IOException {
        logger.addHandler(handler);
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            JsonNode now = answer;
            byte[] body = now.get("body").toString().getBytes(StandardCharsets.UTF_8);
            now.get("headers").fields().forEachRemaining(
                    header -> exchange.getResponseHeaders().add(header.getKey(), header.getValue().asText()));
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(now.get("status").asInt(), body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        logger.removeHandler(handler);
        server.stop(0);
    }

    @Test
    void corpusLogsAFailureByItsKindOnceAMinute() {
        String peer = "146.70.116.130";
        for (JsonNode c : FAILED.get("cases")) {
            for (boolean failClosed : new boolean[] {false, true}) {
                String why = c.get("name").asText() + ", failClosed " + failClosed;
                answer = c;
                records.clear();
                AtomicLong clock = new AtomicLong();
                Core<String> core = core(options().failClosed(failClosed), clock);

                Lookup first = core.evaluate(peer);

                JsonNode expect = FAILED.get("expect").get(failClosed ? "failClosed" : "failOpen");
                assertEquals(expect.get("passes").asBoolean(), !first.isBlocked(), why);
                assertTrue(first.result().isEmpty(), why + ": nothing is attached");
                for (String other : PEERS) {
                    clock.addAndGet(Duration.ofSeconds(10).toNanos());
                    core.evaluate(other);
                }
                clock.set(Duration.ofSeconds(60).toNanos() - 1);
                core.evaluate(peer);

                JsonNode log = c.get("log");
                if (log.isNull()) {
                    assertEquals(List.of(), messages(), why);
                    continue;
                }
                assertEquals(1, records.size(), why + ": one line in the minute " + messages());
                assertEquals(log.get("level").asText().equals("error") ? Level.SEVERE : Level.WARNING,
                        records.get(0).getLevel(), why);
                String line = records.get(0).getMessage();
                assertTrue(line.contains(log.get("names").asText()), why + ": " + line);
                assertTrue(line.contains(failClosed ? "refused" : "pass"), why + ": " + line);
                c.get("body").forEach(text -> assertFalse(line.contains(text.asText()), why + ": " + line));
                assertFalse(line.contains(peer), why + ": " + line);

                clock.set(Duration.ofSeconds(log.get("atMostPerSeconds").asLong()).toNanos());
                core.evaluate(peer);
                assertEquals(2, records.size(), why + ": again after the minute");
            }
        }
    }

    // A refused key, a failure that passes and a spent quota, all inside one minute, are each told.
    @Test
    void eachKindOfFailureKeepsAMinuteOfItsOwn() {
        Core<String> core = core(options(), new AtomicLong());

        for (String name : List.of("unknown-key", "server-fault", "key-refused", "rate-limited")) {
            answer = named(name);
            core.evaluate(PEERS.get(0));
        }
        answer = section("quotaSpent");
        core.evaluate(PEERS.get(0));

        assertEquals(3, records.size(), messages().toString());
        assertTrue(messages().get(0).contains("unauthorized"), messages().get(0));
        assertTrue(messages().get(1).contains("server_error"), messages().get(1));
        assertTrue(messages().get(2).contains("quota_exceeded"), messages().get(2));
    }

    // One minute for both, so a site is told once that nobody is being checked.
    @Test
    void aWrongBaseUrlSharesTheRefusedKeysMinute() {
        Core<String> core = core(options(), new AtomicLong());

        answer = named("wrong-base-url");
        core.evaluate(PEERS.get(0));
        answer = named("unknown-key");
        core.evaluate(PEERS.get(1));

        assertEquals(1, records.size(), messages().toString());
        assertTrue(messages().get(0).contains("404"), messages().get(0));
    }

    @Test
    void anApiThatCannotBeReachedIsAWarning() throws IOException {
        int closed;
        try (ServerSocket socket = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            closed = socket.getLocalPort();
        }
        Core<String> core = core(options().baseUrl("http://127.0.0.1:" + closed), new AtomicLong());

        Lookup looked = core.evaluate(PEERS.get(0));

        assertEquals(ErrorKind.NETWORK, looked.error().orElseThrow().kind());
        assertEquals(1, records.size(), messages().toString());
        assertEquals(Level.WARNING, records.get(0).getLevel());
        assertTrue(records.get(0).getMessage().contains("network"), records.get(0).getMessage());
    }

    @Test
    void aWarningGoesWhereTheCallersWarningsGoAndAnErrorDoesNot() {
        List<String> warnings = new ArrayList<>();
        Core<String> core = core(options().onWarn(warnings::add), new AtomicLong());

        answer = named("server-fault");
        core.evaluate(PEERS.get(0));
        answer = named("unknown-key");
        core.evaluate(PEERS.get(0));

        assertEquals(1, warnings.size(), warnings.toString());
        assertTrue(warnings.get(0).contains("server_error"), warnings.get(0));
        assertEquals(1, records.size(), messages().toString());
        assertEquals(Level.SEVERE, records.get(0).getLevel());
    }

    private Options<String> options() {
        return new Options<String>()
                .apiKey("k")
                .baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                .blockCondition(Map.of("is_vpn", true));
    }

    private static Core<String> core(Options<String> options, AtomicLong clock) {
        return new Core<>(options, request -> request, null, clock::get);
    }

    private List<String> messages() {
        return records.stream().map(LogRecord::getMessage).toList();
    }

    private static JsonNode named(String name) {
        for (JsonNode c : FAILED.get("cases")) {
            if (c.get("name").asText().equals(name)) {
                return c;
            }
        }
        throw new AssertionError("no " + name + " in the corpus's failed lookups");
    }

    private static JsonNode section(String name) {
        try {
            return new ObjectMapper().readTree(Path.of("testdata", "testdata.json").toFile())
                    .get("middleware").get(name);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
