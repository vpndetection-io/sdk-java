package io.vpndetection.middleware;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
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
 * A capped lookup fails open and says so: one ERROR-level line naming {@code quota_exceeded}, at
 * most once a minute per middleware however many requests are capped, and nothing at all for a
 * request that is not. The clock the spacing runs on is moved rather than waited on.
 */
class CappedLogTest {
    private static final String CAPPED = "{\"ip\":\"%s\",\"cap_reached\":true}";
    private static final String FULL = "{\"ip\":\"%s\",\"is_vpn\":false,\"cap_reached\":false}";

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

    @BeforeEach
    void start() throws IOException {
        logger.addHandler(handler);
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        // Every address is capped but 9.9.9.9, which gets a full answer.
        server.createContext("/", exchange -> {
            String ip = exchange.getRequestURI().getPath().substring(1);
            byte[] body = String.format(ip.equals("9.9.9.9") ? FULL : CAPPED, ip).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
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
}
