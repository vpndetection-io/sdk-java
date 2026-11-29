package io.vpndetection.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.vpndetection.Bogon;
import io.vpndetection.BatchResult;
import io.vpndetection.ErrorKind;
import io.vpndetection.Result;
import io.vpndetection.VPNDetectionException;
import io.vpndetection.integration.Staging.Answer;
import io.vpndetection.integration.Staging.Probe;
import io.vpndetection.integration.Tiers.Rung;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * The published library looking addresses up against the staging API.
 *
 * <p>Nothing here pins a field COUNT. The tiers are asserted as a RELATION, each one serving a
 * superset of the tier below it, so a pricing change stays a pricing change instead of arriving as
 * a red SDK build.
 */
class LookupTest {
    @Test
    void aLookupWithoutAKeyAnswersIpAndIsVpnAtTheLeast() {
        Answer answer = Staging.answerFor(Tiers.unauth());

        assertEquals(Staging.PROBE, answer.raw().get("ip"));
        assertInstanceOf(Boolean.class, answer.raw().get("is_vpn"));
        Staging.assertServedByTier(answer);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("keyedTiers")
    void aKeyReachesTheWireAndItsAnswerKeepsTheShape(Rung rung) {
        skipUnlessObservable(rung);

        Answer answer = Staging.answerFor(rung);

        // Staging.answerFor fails the run outright when a keyed tier answered unauthenticated;
        // saying it again here is what makes this test about the key rather than about the shape.
        assertTrue(answer.carriedKey(), rung.tier() + ": the key never reached the wire");
        Staging.assertServedByTier(answer);
    }

    @Test
    void eachTierServesASupersetOfTheTierBelow() {
        skipWithoutALadder();

        String belowTier = null;
        Set<String> below = null;
        for (Rung rung : Tiers.observable()) {
            // trial_expired marks a free key's answers, and no other: it is not a field a tier
            // serves.
            Set<String> fields = new LinkedHashSet<>(Staging.answerFor(rung).raw().keySet());
            fields.remove("trial_expired");
            // A free key's basics lack is_vpn, which the rung below answers: the relation holds
            // with that one member exempt, and only where trial_expired says so.
            boolean basics = Boolean.TRUE.equals(Staging.answerFor(rung).raw().get("trial_expired"));
            System.out.println(rung.tier() + ": " + fields.size() + " fields");
            if (below != null) {
                for (String field : below) {
                    if (basics && field.equals("is_vpn")) {
                        continue;
                    }
                    assertTrue(fields.contains(field),
                            rung.tier() + " drops a field " + belowTier + " serves");
                }
                // Without this a run whose keys all resolved to one plan would pass: identical sets
                // satisfy containment in both directions.
                if (rung.widens()) {
                    assertTrue(fields.size() > below.size(),
                            rung.tier() + " answers no more fields than " + belowTier);
                }
            }
            if (!rung.tier().equals("free")) {
                belowTier = rung.tier();
                below = fields;
            }
        }
    }

    @Test
    void aFreePlanKeysAnswerIsFullOrTheBasicsAndSaysWhich() {
        skipUnlessObservable(Tiers.free());
        Map<String, Object> raw = Staging.answerFor(Tiers.free()).raw();

        Boolean expired = assertInstanceOf(Boolean.class, raw.get("trial_expired"),
                "a free-plan key answers trial_expired");
        // The organization's answers are in full on its first lookups of the UTC day and the
        // basics after: which half a run sees depends on the day's count.
        assertEquals(!expired, raw.containsKey("is_hosting"),
                "is_hosting is served exactly while the day's full answers last");
        assertTrue(expired || raw.containsKey("is_vpn"), "is_vpn is served unless trial_expired is true");
    }

    @Test
    void aFreePlanKeysBatchOfTwoIsRefusedAsABadRequestOnce() {
        skipUnlessObservable(Tiers.free());
        Probe probe = Staging.clientFor(Tiers.free());

        LinkedHashMap<String, BatchResult> got = probe.client().lookupBatch(List.of(Staging.PROBE, "8.8.8.8"));

        for (String ip : List.of(Staging.PROBE, "8.8.8.8")) {
            VPNDetectionException refused = got.get(ip).error()
                    .orElseThrow(() -> new AssertionError(ip + ": a free-plan key's batch of two must fail"));
            assertEquals(ErrorKind.BAD_REQUEST, refused.kind());
            assertEquals(Optional.of(402), refused.statusCode());
            assertFalse(refused.retryable());
        }
        assertEquals(List.of("/batch"),
                probe.recorder().facts().stream().map(fact -> fact.path()).toList(),
                "one request, never retried");
    }

    @Test
    void aFreePlanKeysBatchOfOneIsAnswered() {
        skipUnlessObservable(Tiers.free());
        Probe probe = Staging.clientFor(Tiers.free());

        LinkedHashMap<String, BatchResult> got = probe.client().lookupBatch(List.of(Staging.PROBE));

        assertTrue(got.get(Staging.PROBE).isSuccess(), "a free-plan key's batch of one failed: " + got.get(Staging.PROBE));
        // Read off the wire, since the client this suite resolves may predate the member.
        Map<String, Object> served = Staging.jsonBody(probe.recorder(), "/batch");
        Object answer = served.get("results") instanceof Map<?, ?> results ? results.get(Staging.PROBE) : null;
        assertTrue(answer instanceof Map<?, ?> fields && fields.get("trial_expired") instanceof Boolean,
                "the answer carries trial_expired");
    }

    @Test
    void aFieldAHigherTierServesIsAbsentOnALowerOneNeverFalse() {
        skipWithoutALadder();

        List<Rung> rungs = Tiers.observable();
        List<Answer> answers = rungs.stream().map(Staging::answerFor).toList();
        int compared = 0;

        for (int i = 0; i < answers.size(); i++) {
            Answer lower = answers.get(i);
            Set<String> above = new LinkedHashSet<>();
            answers.subList(i + 1, answers.size()).forEach(higher -> above.addAll(higher.raw().keySet()));
            for (String field : above) {
                if (lower.raw().containsKey(field) || !Staging.ACCESSORS.containsKey(field)) {
                    continue;
                }
                assertTrue(Staging.ACCESSORS.get(field).apply(lower.result()).isEmpty(),
                        field + " is not in the " + rungs.get(i).tier() + " plan, so it must read as empty");
                compared++;
            }
        }

        // Every tier answering the same fields makes this test a no-op, which is what a run whose
        // keys all resolved to one plan looks like. Say so rather than passing on nothing.
        Assumptions.assumeTrue(compared > 0, "no observable tier serves a field another one lacks");
    }

    @Test
    void aBogonIsAnsweredWithoutTouchingTheNetwork() {
        Probe probe = Staging.clientFor(Tiers.unauth());

        Result result = probe.client().lookup("10.0.0.1");

        assertEquals(List.of(), probe.recorder().facts(), "the bogon path reached the network");
        assertTrue(result.isBogon());
        assertFalse(result.isVpn());
        assertTrue(Bogon.isBogon("10.0.0.1"), "the standalone form must agree");
        // A bogon answers the WIDEST shape whatever the plan: every flag present and false, every
        // detail object present and empty. It is the one answer nobody should read a plan from.
        Staging.ACCESSORS.forEach((field, accessor) -> {
            Optional<?> held = accessor.apply(result);
            assertTrue(held.isPresent(), "a bogon answers every member, and " + field + " is missing");
            if (field.startsWith("is_")) {
                assertEquals(false, held.get(), "a bogon must answer " + field + " false, not empty");
            }
        });
    }

    @Test
    void aBatchWithoutAKeyIsRefusedOnceAndItsBogonStillAnswered() {
        Probe probe = Staging.clientFor(Tiers.unauth());

        LinkedHashMap<String, BatchResult> got = probe.client().lookupBatch(
                // Two addresses on the wire: a keyless batch of one is answered as its lookup.
                List.of(Staging.PROBE, "8.8.8.8", "10.0.0.1"));

        assertTrue(got.get("10.0.0.1").orElseThrow().isBogon());
        VPNDetectionException refused = got.get(Staging.PROBE).error()
                .orElseThrow(() -> new AssertionError("a batch without a key must fail"));
        assertEquals(ErrorKind.UNAUTHORIZED, refused.kind());
        assertEquals(Optional.of(401), refused.statusCode());
        assertFalse(refused.retryable());
        assertEquals(List.of("/batch"),
                probe.recorder().facts().stream().map(fact -> fact.path()).toList(),
                "one request, never retried");
    }

    @Test
    void aBatchCollapsesDuplicatesAndKeepsBogonsOffTheWire() {
        // A batch needs a paid plan, and starter is the cheapest.
        skipUnlessObservable(Tiers.paid());
        Probe probe = Staging.clientFor(Tiers.paid());

        LinkedHashMap<String, BatchResult> got = probe.client().lookupBatch(
                List.of(Staging.PROBE, "8.8.8.8", Staging.PROBE, "10.0.0.1", "8.8.8.8"));

        assertEquals(List.of(Staging.PROBE, "8.8.8.8", "10.0.0.1"), List.copyOf(got.keySet()));
        // Distinct paths rather than a call count, so a retry against a wobbling staging cannot
        // read as a failure to deduplicate.
        Set<String> asked = new TreeSet<>();
        probe.recorder().facts().forEach(fact -> asked.add(fact.path()));
        assertEquals(Set.of("/batch"), asked, "the batch went somewhere other than POST /batch");
        assertTrue(probe.recorder().carriedKey(), "the paid key never reached the wire");
        // The endpoint keys its answer by exactly the strings it was sent, so this is what went out.
        Map<String, Object> served = Staging.jsonBody(probe.recorder(), "/batch");
        Set<String> sent = new TreeSet<>();
        for (String part : List.of("results", "errors")) {
            if (served.get(part) instanceof Map<?, ?> entries) {
                entries.keySet().forEach(ip -> sent.add((String) ip));
            }
        }
        assertEquals(new TreeSet<>(Set.of("8.8.8.8", Staging.PROBE)), sent,
                "the batch sent something other than the two servable addresses");
        assertTrue(got.get("10.0.0.1").orElseThrow().isBogon());
        for (String ip : List.of(Staging.PROBE, "8.8.8.8")) {
            assertTrue(got.get(ip).isSuccess(), ip + " failed: " + got.get(ip));
        }
    }

    static List<Rung> keyedTiers() {
        return Tiers.RUNGS.stream().filter(rung -> rung.secret() != null).toList();
    }

    private static void skipUnlessObservable(Rung rung) {
        Assumptions.assumeTrue(Tiers.skipFor(rung) == null, () -> Tiers.skipFor(rung));
    }

    // The ladder needs two rungs to say anything. The unauthenticated one is always there, so this
    // only fires when no tier secret at all is configured.
    private static void skipWithoutALadder() {
        Assumptions.assumeTrue(Tiers.observable().size() >= 2,
                "no tier secret is set, so there is no ladder to compare");
    }
}
