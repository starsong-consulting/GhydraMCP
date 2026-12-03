package eu.starsong.ghidra.service;

import eu.starsong.ghidra.service.SearchService.Hit;
import org.junit.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Pure-logic tests for the search ranking. No Program needed: {@code rankHits} and
 * {@code scoreFor} are the parts that decide what a client actually sees.
 */
public class SearchServiceTest {

    private static Hit hit(String kind, String name, int score) {
        return new Hit(kind, name, "0x401000", null, score);
    }

    @Test
    public void higherScoreComesFirst() {
        List<Hit> hits = List.of(
            hit("symbol", "crypt_helper", 70),
            hit("function", "crypt", 100),
            hit("string", "cryptography", 50));

        List<Hit> ranked = SearchService.rankHits(hits, 10);

        assertEquals("crypt", ranked.get(0).name());
        assertEquals("crypt_helper", ranked.get(1).name());
        assertEquals("cryptography", ranked.get(2).name());
    }

    @Test
    public void oneKindCannotHideTheOthers() {
        // The defect this pins: a query matching many functions used to truncate to `limit`
        // in kind order, so every string/symbol/comment/byte hit fell off the page.
        List<Hit> hits = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            hits.add(hit("function", "fn_" + i, 70));
        }
        hits.add(hit("string", "the interesting string", 70));
        hits.add(hit("comment", "the interesting comment", 70));

        List<Hit> ranked = SearchService.rankHits(hits, 20);

        assertEquals(20, ranked.size());
        long functions = ranked.stream().filter(h -> "function".equals(h.kind())).count();
        assertTrue("the per-kind cap must leave room for the other kinds", functions < 20);
        assertTrue(ranked.stream().anyMatch(h -> "string".equals(h.kind())));
        assertTrue(ranked.stream().anyMatch(h -> "comment".equals(h.kind())));
    }

    @Test
    public void tiesBreakByKindThenName() {
        List<Hit> hits = List.of(
            hit("bytes", "deadbeef", 70),
            hit("function", "zeta", 70),
            hit("function", "alpha", 70),
            hit("symbol", "mid", 70));

        List<Hit> ranked = SearchService.rankHits(hits, 10);

        assertEquals("function", ranked.get(0).kind());
        assertEquals("alpha", ranked.get(0).name());
        assertEquals("zeta", ranked.get(1).name());
        assertEquals("symbol", ranked.get(2).kind());
        assertEquals("bytes", ranked.get(3).kind());
    }

    @Test
    public void emptyAndNonPositiveLimits() {
        assertTrue(SearchService.rankHits(List.of(), 10).isEmpty());
        assertTrue(SearchService.rankHits(List.of(hit("function", "a", 100)), 0).isEmpty());
    }

    @Test
    public void pageIsToppedUpWhenTheCapLeavesItShort() {
        List<Hit> hits = new ArrayList<>();
        for (int i = 0; i < 30; i++) {
            hits.add(hit("function", "fn_" + i, 70));
        }

        // per-kind cap is max(10, limit/2) = 10, so the first pass keeps 10; the top-up
        // must fill the page instead of returning a short result.
        List<Hit> ranked = SearchService.rankHits(hits, 20);

        assertEquals(20, ranked.size());
    }

    @Test
    public void identicalHitsAreNotCollapsed() {
        // Hit is a record: two legitimate hits with the same fields are equal, and a
        // contains()-based top-up used to drop one of them.
        List<Hit> ranked = SearchService.rankHits(
            List.of(hit("function", "same", 70), hit("function", "same", 70)), 10);

        assertEquals(2, ranked.size());
    }

    @Test
    public void topUpKeepsDuplicates() {
        List<Hit> hits = new ArrayList<>();
        for (int i = 0; i < 30; i++) {
            hits.add(hit("function", "fn_" + i, 70));
        }
        hits.add(hit("function", "dup", 70));
        hits.add(hit("function", "dup", 70));

        List<Hit> ranked = SearchService.rankHits(hits, 20);

        assertEquals(20, ranked.size());
        assertEquals(2, ranked.stream().filter(h -> "dup".equals(h.name())).count());
    }

    @Test
    public void scoreForPrefersExactThenPrefixThenSubstring() {
        assertEquals(100, SearchService.scoreFor("function", "crypt", null, "crypt"));
        assertEquals(85, SearchService.scoreFor("function", "crypt_init", null, "crypt"));
        assertEquals(70, SearchService.scoreFor("function", "x_crypt_y", null, "crypt"));
        assertEquals(50, SearchService.scoreFor("comment", null, "uses crypt here", "crypt"));
        assertEquals(60, SearchService.scoreFor("bytes", "deadbeef", null, "crypt"));
    }
}
