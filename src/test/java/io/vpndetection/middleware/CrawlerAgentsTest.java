package io.vpndetection.middleware;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.github.benmanes.caffeine.cache.Ticker;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * What an address's crawler agents are remembered for: an hour from its first one, which adding
 * another does not extend. The cache's clock is moved rather than waited on.
 */
class CrawlerAgentsTest {
    private static final String IP = "66.249.66.1";

    private static String crawler(int n) {
        return "Mozilla/5.0 (compatible; Examplebot/" + n + ".0)";
    }

    private static void pass(AtomicLong now, Duration time) {
        now.addAndGet(time.toNanos());
    }

    @Test
    void anAddressIsRememberedAnHourFromItsFirstAgentAndAnotherAgentDoesNotExtendIt() {
        AtomicLong now = new AtomicLong();
        Ticker ticker = now::get;
        CrawlerAgents agents = new CrawlerAgents(ticker);
        for (int n = 1; n <= 3; n++) {
            assertEquals(crawler(n), agents.claim(IP, crawler(n)).agent());
        }
        pass(now, Duration.ofMinutes(50));
        assertEquals(crawler(4), agents.claim(IP, crawler(4)).agent(), "the fourth, ten minutes before the hour");
        assertNull(agents.claim(IP, crawler(5)).agent(), "a fifth is refused while the four are remembered");

        pass(now, Duration.ofMinutes(10).minusMillis(1));
        assertNull(agents.claim(IP, crawler(5)).agent(), "still remembered a millisecond before the hour");

        pass(now, Duration.ofMillis(1));
        assertEquals(crawler(5), agents.claim(IP, crawler(5)).agent(), "forgotten an hour after the first");
        assertEquals(crawler(1), agents.claim(IP, crawler(1)).agent());
    }

    @Test
    void readingAnAgentAgainDoesNotExtendItEither() {
        AtomicLong now = new AtomicLong();
        Ticker ticker = now::get;
        CrawlerAgents agents = new CrawlerAgents(ticker);
        for (int n = 1; n <= 4; n++) {
            agents.claim(IP, crawler(n));
        }
        pass(now, Duration.ofMinutes(59));
        assertEquals(crawler(1), agents.claim(IP, crawler(1)).agent());
        pass(now, Duration.ofMinutes(1));
        assertEquals(crawler(5), agents.claim(IP, crawler(5)).agent());
    }

    // A selector can answer whatever a visitor writes into a header, so only a public address is
    // remembered, under one text.
    @Test
    void onlyAPublicAddressIsRemembered() {
        CrawlerAgents agents = new CrawlerAgents();
        String long8k = "z".repeat(8192);
        for (String ip : List.of(long8k, "9.9.9.9 " + long8k, "2606:4700:4700::1111%" + long8k,
                "fe80::1%" + long8k, "2606:4700:4700::1111%eth0", "::ffff:8.8.8.8%eth0", "10.0.0.1",
                "127.0.0.1", "::1", "fd00::7", "::ffff:10.0.0.1", "example.com", "9.9.9.9:443", "1.2.3",
                "[2606:4700:4700::1111]", "2606:4700:4700::1111/64", "2606:4700:4700:1:2:3:4::5", "")) {
            assertNull(agents.claim(ip, crawler(1)), ip);
        }
        assertEquals(Set.of(), agents.seen.asMap().keySet());

        for (String ip : List.of("2606:4700:4700::1111", "2606:4700:4700:0:0:0:0:1111", "8.8.8.8",
                "008.008.008.008", "::ffff:8.8.8.8", "0:0:0:0:0:ffff:808:808")) {
            assertNotNull(agents.claim(ip, crawler(1)), ip);
        }
        assertEquals(Set.of("2606:4700:4700:0:0:0:0:1111", "8.8.8.8"), agents.seen.asMap().keySet());
    }

    // Only the first 1,024 bytes reach the API, so agents that differ past them are one agent: one
    // record, one lookup, and no place taken among the address's four.
    @Test
    void anAgentIsRememberedAsTheApiReadsIt() {
        CrawlerAgents agents = new CrawlerAgents();
        String read = "Googlebot/2.1 " + "x".repeat(1010);
        for (int n = 1; n <= 5; n++) {
            assertEquals(read, agents.claim(IP, read + n).agent(), "agent " + n);
        }
        assertEquals(List.of(read), agents.seen.asMap().get(IP));

        // A crawler named only past what is read is no crawler to the API either.
        assertNull(agents.claim("8.8.8.8", "x".repeat(1024) + " Googlebot/2.1"));

        // A surrogate pair across the limit is left out whole, never halved.
        String halved = "Googlebot/2.1 " + "x".repeat(1009) + "\uD83E\uDD16";
        assertEquals(halved.substring(0, 1023), agents.claim("9.9.9.9", halved).agent());
    }

    @Test
    void aHeaderNamingNoCrawlerHasNoClaim() {
        CrawlerAgents agents = new CrawlerAgents();
        assertNull(agents.claim(IP, null));
        assertNull(agents.claim(IP, ""));
        assertNull(agents.claim(IP, "curl/8.0"));
        assertNotNull(agents.claim(IP, "Googlebot/2.1"));
    }
}
