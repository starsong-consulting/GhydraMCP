package eu.starsong.ghidra.service;

import eu.starsong.ghidra.util.GhidraSwing;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.task.TaskMonitor;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Unified search across the things an analyst actually hunts for: function names, symbols,
 * defined strings, comments and raw bytes.
 *
 * <p>Hits are RANKED, not concatenated in kind order: a query that matches hundreds of
 * functions used to push every string, symbol, comment and byte hit off the page, because
 * the fixed kind order was simply truncated to {@code limit}. Relevance decides the order
 * and a per-kind cap guarantees that no single kind can hide the others.
 */
public class SearchService {

    /** One search result, with the relevance score that ordered it. */
    public record Hit(String kind, String name, String address, String snippet, int score) {
    }

    private static final int MAX_PER_KIND = 200;
    private static final int MAX_BYTES_HITS = 50;
    private static final int SNIPPET_LIMIT = 160;
    /** Tie-break order when two hits score the same. */
    private static final List<String> KIND_ORDER =
        List.of("function", "symbol", "string", "comment", "bytes");

    /**
     * Search a program.
     *
     * @param kinds subset of {functions, symbols, strings, comments, bytes}
     */
    public List<Hit> search(Program program, String query, Set<String> kinds, int limit) {
        if (query == null || query.isEmpty()) {
            throw new IllegalArgumentException("q is required");
        }
        String needle = query.toLowerCase(Locale.ROOT);
        List<Hit> hits = new ArrayList<>();

        return GhidraSwing.runRead(() -> {
            if (kinds.contains("functions")) {
                searchFunctions(program, needle, hits);
            }
            if (kinds.contains("symbols")) {
                searchSymbols(program, needle, hits);
            }
            if (kinds.contains("strings")) {
                searchStrings(program, needle, hits);
            }
            if (kinds.contains("comments")) {
                searchComments(program, needle, hits);
            }
            if (kinds.contains("bytes")) {
                searchBytes(program, query, hits);
            }
            return rankHits(hits, limit);
        });
    }

    /**
     * Order hits by relevance and trim them to {@code limit}.
     *
     * <p>Pure logic (no Program needed): highest score first, then the kind order above, then
     * the name. A per-kind cap of {@code max(10, limit / 2)} keeps one kind from filling the
     * whole page, so a broad function match cannot hide the string, symbol, comment and byte
     * hits that are often the interesting ones.
     */
    public static List<Hit> rankHits(List<Hit> hits, int limit) {
        if (hits.isEmpty() || limit <= 0) {
            return List.of();
        }
        int perKindCap = Math.max(10, limit / 2);

        List<Hit> sorted = new ArrayList<>(hits);
        sorted.sort(Comparator
            .comparingInt(Hit::score).reversed()
            .thenComparingInt(hit -> KIND_ORDER.indexOf(hit.kind()))
            .thenComparing(hit -> hit.name() == null ? "" : hit.name()));

        List<Hit> out = new ArrayList<>();
        Map<String, Integer> perKind = new LinkedHashMap<>();
        boolean[] taken = new boolean[sorted.size()];
        for (int i = 0; i < sorted.size() && out.size() < limit; i++) {
            Hit hit = sorted.get(i);
            int used = perKind.getOrDefault(hit.kind(), 0);
            if (used >= perKindCap) {
                continue;
            }
            perKind.put(hit.kind(), used + 1);
            out.add(hit);
            taken[i] = true;
        }
        // If the per-kind cap left the page short, top it up with the best remaining hits.
        // Tracked by index on purpose: Hit is a record, so two legitimate hits with the same
        // fields are equal and a contains() check would silently drop one of them.
        for (int i = 0; i < sorted.size() && out.size() < limit; i++) {
            if (!taken[i]) {
                out.add(sorted.get(i));
                taken[i] = true;
            }
        }
        return out;
    }

    /** Relevance of a hit: an exact name match beats a prefix, which beats a substring. */
    static int scoreFor(String kind, String name, String snippet, String needle) {
        String n = name == null ? "" : name.toLowerCase(Locale.ROOT);
        if (n.equals(needle)) {
            return 100;
        }
        if (n.startsWith(needle)) {
            return 85;
        }
        if (n.contains(needle)) {
            return 70;
        }
        if (snippet != null && snippet.toLowerCase(Locale.ROOT).contains(needle)) {
            return 50;
        }
        // Byte hits and address-only matches carry no name or snippet to compare.
        return "bytes".equals(kind) ? 60 : 30;
    }

    private void searchFunctions(Program program, String needle, List<Hit> hits) {
        int found = 0;
        for (Function fn : program.getFunctionManager().getFunctions(true)) {
            if (found >= MAX_PER_KIND) {
                break;
            }
            String name = fn.getName(true);
            if (name != null && name.toLowerCase(Locale.ROOT).contains(needle)) {
                String prototype = snippet(fn.getPrototypeString(false, false));
                hits.add(new Hit("function", name, fn.getEntryPoint().toString(), prototype,
                    scoreFor("function", name, prototype, needle)));
                found++;
            }
        }
    }

    private void searchSymbols(Program program, String needle, List<Hit> hits) {
        int found = 0;
        SymbolIterator it = program.getSymbolTable().getAllSymbols(true);
        while (it.hasNext() && found < MAX_PER_KIND) {
            Symbol symbol = it.next();
            if (symbol.getSymbolType() == SymbolType.FUNCTION) {
                continue; // already covered by the function search
            }
            String name = symbol.getName();
            if (name != null && name.toLowerCase(Locale.ROOT).contains(needle)) {
                String type = symbol.getSymbolType().toString();
                hits.add(new Hit("symbol", name, symbol.getAddress().toString(), type,
                    scoreFor("symbol", name, type, needle)));
                found++;
            }
        }
    }

    private void searchStrings(Program program, String needle, List<Hit> hits) {
        int found = 0;
        for (Data data : program.getListing().getDefinedData(true)) {
            if (found >= MAX_PER_KIND) {
                break;
            }
            if (!data.hasStringValue()) {
                continue;
            }
            Object value = data.getValue();
            if (value == null) {
                continue;
            }
            String text = value.toString();
            if (text.toLowerCase(Locale.ROOT).contains(needle)) {
                String snippet = snippet(text);
                hits.add(new Hit("string", data.getLabel(), data.getAddress().toString(), snippet,
                    scoreFor("string", data.getLabel(), snippet, needle)));
                found++;
            }
        }
    }

    private void searchComments(Program program, String needle, List<Hit> hits) {
        Listing listing = program.getListing();
        AddressIterator addresses = listing.getCommentAddressIterator(program.getMemory(), true);
        int found = 0;
        CommentType[] types = {
            CommentType.EOL, CommentType.PRE, CommentType.POST,
            CommentType.PLATE, CommentType.REPEATABLE
        };
        while (addresses.hasNext() && found < MAX_PER_KIND) {
            Address address = addresses.next();
            for (CommentType type : types) {
                String comment = listing.getComment(type, address);
                if (comment != null && comment.toLowerCase(Locale.ROOT).contains(needle)) {
                    String snippet = snippet(comment);
                    hits.add(new Hit("comment", type.toString(), address.toString(), snippet,
                        scoreFor("comment", null, snippet, needle)));
                    found++;
                    break;
                }
            }
        }
    }

    private void searchBytes(Program program, String query, List<Hit> hits) {
        byte[] pattern = parsePattern(query);
        if (pattern == null || pattern.length == 0) {
            return;
        }
        Memory memory = program.getMemory();
        Address cursor = program.getMinAddress();
        Address end = program.getMaxAddress();
        int found = 0;
        while (cursor != null && found < MAX_BYTES_HITS) {
            Address hit = memory.findBytes(cursor, end, pattern, null, true, TaskMonitor.DUMMY);
            if (hit == null) {
                break;
            }
            hits.add(new Hit("bytes", toHex(pattern), hit.toString(), null, 60));
            found++;
            try {
                cursor = hit.add(1);
            } catch (Exception e) {
                break;
            }
        }
    }

    /** Hex when the query looks like hex, otherwise the ASCII bytes of the query. */
    private byte[] parsePattern(String query) {
        String compact = query.replaceAll("\\s+", "");
        if (compact.length() >= 2 && compact.length() % 2 == 0 && compact.matches("^[0-9a-fA-F]+$")) {
            byte[] bytes = new byte[compact.length() / 2];
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = (byte) Integer.parseInt(compact.substring(i * 2, i * 2 + 2), 16);
            }
            return bytes;
        }
        return query.getBytes(StandardCharsets.UTF_8);
    }

    private String snippet(String text) {
        if (text == null) {
            return null;
        }
        String flat = text.replaceAll("\\s+", " ").trim();
        return flat.length() > SNIPPET_LIMIT ? flat.substring(0, SNIPPET_LIMIT) + "..." : flat;
    }

    private String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    /** The kinds this service understands, for validation and documentation. */
    public static Set<String> supportedKinds() {
        return Set.of("functions", "symbols", "strings", "comments", "bytes");
    }

    /** Group hits by kind, for a summary the client can render. */
    public static Map<String, Integer> countByKind(List<Hit> hits) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (Hit hit : hits) {
            counts.merge(hit.kind(), 1, Integer::sum);
        }
        return counts;
    }
}
