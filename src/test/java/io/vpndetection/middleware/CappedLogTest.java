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
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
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
 * A capped lookup and a spent quota (a 429 with no answer) fail open and say so: one ERROR-level line
 * naming {@code quota_exceeded}, at most once a minute per middleware however many requests fail, the
 * two sharing the minute, and nothing at all for a request that is not one. The clock the spacing runs
 * on is moved rather than waited on.
 */
class CappedLogTest {
    private static final String CAPPED = "{\"ip\":\"%s\",\"cap_reached\":true}";
    private static final String FULL = "{\"ip\":\"%s\",\"is_vpn\":false,\"cap_reached\":false}";

    private static final JsonNode SPENT = quotaSpent();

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

    // What 1.1.1.1 and the rest are answered with; 9.9.9.9 always gets a full answer.
    private volatile String failure = "capped";

    @BeforeEach
    void start() throws IOException {
        logger.addHandler(handler);
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            String ip = exchange.getRequestURI().getPath().substring(1);
            int status = 200;
            String text = String.format(CAPPED, ip);
            if (ip.equals("9.9.9.9")) {
                text = String.format(FULL, ip);
            } else if (failure.equals("spent")) {
                status = SPENT.get("status").asInt();
                text = SPENT.get("body").toString();
                SPENT.get("headers").fields().forEachRemaining(
                        header -> exchange.getResponseHeaders().add(header.getKey(), header.getValue().asText()));
            } else if (failure.equals("error")) {
                status = 500;
                text = "{\"error\":\"internal error\"}";
            }
            byte[] body = text.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, body.length);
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

    private Core<String> core(AtomicLong clock) {
        Options<String> options = new Options<String>()
                .baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                .blockCondition(java.util.Map.of("is_vpn", true))
                .onWarn(message -> { });
        return new Core<>(options, request -> request, null, clock::get);
    }

    @Test
    void aCappedLookupIsLoggedAtErrorLevelOnceAMinute() {
        AtomicLong clock = new AtomicLong();
        Core<String> core = core(clock);

        Lookup first = core.evaluate("1.1.1.1");
        assertTrue(first.result().isEmpty(), "nothing is attached");
        assertFalse(first.isBlocked(), "a capped lookup fails open");
        assertEquals(1, records.size(), "the first capped lookup is logged");
        assertEquals(Level.SEVERE, records.get(0).getLevel(), "at error level");
        assertTrue(records.get(0).getMessage().contains("quota_exceeded"), records.get(0).getMessage());

        // Distinct addresses, so each is its own capped request, not a cache hit; all inside the minute.
        for (String ip : List.of("2.2.2.2", "3.3.3.3", "4.4.4.4", "1.1.1.1")) {
            clock.addAndGet(Duration.ofSeconds(10).toNanos());
            core.evaluate(ip);
        }
        assertEquals(1, records.size(), "the capped requests of one minute log once");

        clock.set(Duration.ofSeconds(60).toNanos() - 1);
        core.evaluate("5.5.5.5");
        assertEquals(1, records.size(), "a nanosecond short of the minute logs nothing");

        clock.set(Duration.ofSeconds(60).toNanos());
        core.evaluate("6.6.6.6");
        assertEquals(2, records.size(), "the next capped request after the minute logs again");
    }

    @Test
    void eachMiddlewareSpacesItsOwnLog() {
        Core<String> one = core(new AtomicLong());
        Core<String> other = core(new AtomicLong());

        one.evaluate("1.1.1.1");
        other.evaluate("2.2.2.2");

        assertEquals(2, records.size());
    }

    @Test
    void aRequestThatIsNotCappedLogsNothing() {
        Core<String> core = core(new AtomicLong());

        Lookup looked = core.evaluate("9.9.9.9");

        assertTrue(looked.result().isPresent());
        assertTrue(looked.error().isEmpty());
        assertEquals(List.of(), records);
    }

    @Test
    void aSpentQuotaIsLoggedAtErrorLevelOnceAMinuteAndFailsOpen() {
        failure = "spent";
        AtomicLong clock = new AtomicLong();
        Core<String> core = core(clock);

        Lookup first = core.evaluate("1.1.1.1");
        assertEquals(ErrorKind.QUOTA_EXCEEDED, first.error().orElseThrow().kind());
        assertTrue(first.result().isEmpty(), "nothing is attached");
        assertFalse(first.isBlocked(), "a spent quota fails open");
        assertEquals(1, records.size(), "the first refused lookup is logged");
        assertEquals(Level.SEVERE, records.get(0).getLevel(), "at error level");
        assertTrue(records.get(0).getMessage().contains("quota_exceeded"), records.get(0).getMessage());

        for (String ip : List.of("2.2.2.2", "3.3.3.3", "4.4.4.4", "1.1.1.1")) {
            clock.addAndGet(Duration.ofSeconds(10).toNanos());
            assertEquals(ErrorKind.QUOTA_EXCEEDED, core.evaluate(ip).error().orElseThrow().kind());
        }
        assertEquals(1, records.size(), "the refused requests of one minute log once");

        clock.set(Duration.ofSeconds(60).toNanos() - 1);
        core.evaluate("5.5.5.5");
        assertEquals(1, records.size(), "a nanosecond short of the minute logs nothing");

        clock.set(Duration.ofSeconds(60).toNanos());
        core.evaluate("6.6.6.6");
        assertEquals(2, records.size(), "the next refused request after the minute logs again");
    }

    @Test
    void aSpentQuotaRefusesUnderFailClosedAndLogsAll() {
        failure = "spent";
        Options<String> options = new Options<String>()
                .baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                .blockCondition(java.util.Map.of("is_vpn", true))
                .failClosed(true)
                .onWarn(message -> { });
        Core<String> core = new Core<>(options, request -> request, null, new AtomicLong()::get);

        Lookup looked = core.evaluate("1.1.1.1");

        assertTrue(looked.isBlocked(), "failClosed refuses a lookup that has no answer");
        assertTrue(looked.result().isEmpty());
        assertEquals(1, records.size());
    }

    @Test
    void aCappedAnswerAndASpentQuotaShareTheMinute() {
        AtomicLong clock = new AtomicLong();
        Core<String> core = core(clock);

        core.evaluate("1.1.1.1");
        failure = "spent";
        clock.addAndGet(Duration.ofSeconds(5).toNanos());
        core.evaluate("2.2.2.2");
        assertEquals(1, records.size(), "a spent quota after a capped answer, inside the minute");

        failure = "capped";
        clock.set(Duration.ofSeconds(60).toNanos());
        core.evaluate("3.3.3.3");
        assertEquals(2, records.size(), "a capped answer after the minute");
        failure = "spent";
        clock.addAndGet(Duration.ofSeconds(5).toNanos());
        core.evaluate("4.4.4.4");
        assertEquals(2, records.size(), "and a spent quota after that one, inside its minute");
    }

    @Test
    void aFailureThatIsNotQuotaExceededLogsNothing() {
        failure = "error";
        Core<String> core = core(new AtomicLong());

        Lookup looked = core.evaluate("1.1.1.1");

        assertEquals(ErrorKind.SERVER_ERROR, looked.error().orElseThrow().kind());
        assertFalse(looked.isBlocked());
        assertEquals(List.of(), records);
    }

    private static JsonNode quotaSpent() {
        try {
            return new ObjectMapper().readTree(Path.of("testdata", "testdata.json").toFile())
                    .get("middleware").get("quotaSpent");
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
