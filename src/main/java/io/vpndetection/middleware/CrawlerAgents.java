package io.vpndetection.middleware;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;
import com.github.benmanes.caffeine.cache.Ticker;
import io.vpndetection.Bogon;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * The crawler agents each address was looked up with. Only a crawler's agent is sent, and an
 * address claiming more than {@link Core#MAX_AGENTS_PER_ADDRESS} of them in an hour sends none past
 * those, so a visitor inventing an agent per request spends at most that many lookups.
 */
final class CrawlerAgents {
    /** How long an address's agents are remembered, from its first one: the client's default TTL. */
    static final Duration REMEMBERED = Duration.ofHours(1);

    // One weight budget for both bounds: an address weighs ENTRY_WEIGHT plus its agents' characters,
    // so the cache holds at most 10,000 addresses, and fewer once their agents are long.
    private static final int ENTRY_WEIGHT = 400;
    private static final long MAX_WEIGHT = 10_000L * ENTRY_WEIGHT;

    // As much of an agent as the API reads. It travels in the lookup's URL, where a longer one can make
    // the URL too long to be served, and a lookup that fails lets the request through.
    private static final int AGENT_MAX_BYTES = 1024;

    /** What a request's agent comes to: the agent the lookup sends, null past the address's bound. */
    record Claim(String agent) {}

    // Package-visible for the tests, which read what is remembered.
    final Cache<String, List<String>> seen;

    CrawlerAgents() {
        this(Ticker.systemTicker());
    }

    CrawlerAgents(Ticker ticker) {
        this.seen = Caffeine.newBuilder()
                .maximumWeight(MAX_WEIGHT)
                .weigher((String ip, List<String> known) -> weight(known))
                .expireAfter(fromFirst())
                .ticker(ticker)
                .build();
    }

    /**
     * This request's claim, or null when it sends no agent and nothing is remembered: its header
     * names no crawler, or its address is not a public one.
     */
    Claim claim(String ip, String header) {
        if (header == null || header.isEmpty()) {
            return null;
        }
        String agent = asRead(header);
        if (!Core.namesCrawler(agent)) {
            return null;
        }
        // A selector can answer whatever a visitor writes into a header, and each text would be kept
        // whole. None needs a record: a bogon is answered locally, and any other text is refused.
        String address = Bogon.publicAddress(ip);
        if (address == null) {
            return null;
        }
        Claim[] claim = new Claim[1];
        seen.asMap().compute(address, (key, known) -> {
            if (known == null) {
                claim[0] = new Claim(agent);
                return List.of(agent);
            }
            if (known.contains(agent)) {
                claim[0] = new Claim(agent);
                return known;
            }
            if (known.size() >= Core.MAX_AGENTS_PER_ADDRESS) {
                claim[0] = new Claim(null);
                return known;
            }
            List<String> grown = new ArrayList<>(known);
            grown.add(agent);
            claim[0] = new Claim(agent);
            return List.copyOf(grown);
        });
        return claim[0];
    }

    /**
     * Whether the cut took the crawler's name out of a public address's agent, which then goes unsent
     * and claims nothing, as one naming no crawler.
     */
    boolean nameCutOff(String ip, String header) {
        if (header == null) {
            return false;
        }
        String agent = asRead(header);
        return agent.length() < header.length() && !Core.namesCrawler(agent) && Core.namesCrawler(header)
                && Bogon.publicAddress(ip) != null;
    }

    // The agent's first AGENT_MAX_BYTES bytes of UTF-8, cut between two characters, never inside one.
    private static String asRead(String agent) {
        int bytes = 0;
        int end = 0;
        while (end < agent.length()) {
            int c = agent.codePointAt(end);
            bytes += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
            if (bytes > AGENT_MAX_BYTES) {
                break;
            }
            end += Character.charCount(c);
        }
        return agent.substring(0, end);
    }

    private static int weight(List<String> known) {
        long chars = ENTRY_WEIGHT;
        for (String agent : known) {
            chars += agent.length();
        }
        return (int) Math.min(chars, Integer.MAX_VALUE);
    }

    // The hour runs from the address's first agent: adding one, or reading, leaves what is left.
    private static Expiry<String, List<String>> fromFirst() {
        return new Expiry<>() {
            @Override
            public long expireAfterCreate(String ip, List<String> known, long now) {
                return REMEMBERED.toNanos();
            }

            @Override
            public long expireAfterUpdate(String ip, List<String> known, long now, long left) {
                return left;
            }

            @Override
            public long expireAfterRead(String ip, List<String> known, long now, long left) {
                return left;
            }
        };
    }
}
