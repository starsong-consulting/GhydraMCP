package eu.starsong.ghidra.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Keeps the last decompilation of a function so a later decompile can be diffed against it.
 *
 * <p>This makes iterative reverse engineering reviewable: rename a type, re-decompile, and
 * see exactly which lines changed instead of re-reading the whole function. Each snapshot
 * also stores a SHA-256 of the code, so a client can tell "unchanged" from "changed" without
 * diffing, and can detect that a stored snapshot belongs to a different program state.
 */
public class SnapshotService {

    /** A stored decompilation, with the hash of its text. */
    public record Snapshot(String functionName, String functionAddress, String code,
                           String hash, long timestamp) {
    }

    private static final int MAX_SNAPSHOTS = 64;
    private static final int MAX_DIFF_LINES = 5_000;

    private final Map<String, Snapshot> snapshots = new ConcurrentHashMap<>();

    /** Store (or replace) the snapshot for a function. */
    public Snapshot take(String programKey, String functionName, String functionAddress, String code) {
        Snapshot snapshot = new Snapshot(functionName, functionAddress, code, hashOf(code),
            System.currentTimeMillis());
        snapshots.put(key(programKey, functionAddress), snapshot);
        prune();
        return snapshot;
    }

    /** SHA-256 of the decompilation text, so "unchanged" is answerable without a diff. */
    public static String hashOf(String code) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest((code == null ? "" : code).getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(bytes.length * 2);
            for (byte b : bytes) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** The stored snapshot for a function, if any. */
    public Optional<Snapshot> get(String programKey, String functionAddress) {
        return Optional.ofNullable(snapshots.get(key(programKey, functionAddress)));
    }

    /** Forget the snapshot for a function. */
    public boolean clear(String programKey, String functionAddress) {
        return snapshots.remove(key(programKey, functionAddress)) != null;
    }

    private String key(String programKey, String functionAddress) {
        return programKey + "@" + functionAddress;
    }

    private void prune() {
        if (snapshots.size() <= MAX_SNAPSHOTS) {
            return;
        }
        List<Map.Entry<String, Snapshot>> entries = new ArrayList<>(snapshots.entrySet());
        entries.sort((a, b) -> Long.compare(a.getValue().timestamp(), b.getValue().timestamp()));
        for (int i = 0; i < entries.size() - MAX_SNAPSHOTS; i++) {
            snapshots.remove(entries.get(i).getKey());
        }
    }

    /**
     * Line diff between a stored snapshot and the current code.
     *
     * <p>Returns the changed lines with {@code context} unchanged lines around each hunk,
     * plus counts. Both sides are capped so a pathological function cannot blow up memory.
     */
    public Map<String, Object> diff(Snapshot previous, String currentCode, int context) {
        List<String> before = splitLines(previous.code());
        List<String> after = splitLines(currentCode);

        int added = 0;
        int removed = 0;

        // Longest common subsequence over lines; capped so the table stays bounded.
        int n = before.size();
        int m = after.size();
        int[][] lcs = new int[n + 1][m + 1];
        for (int i = n - 1; i >= 0; i--) {
            for (int j = m - 1; j >= 0; j--) {
                lcs[i][j] = before.get(i).equals(after.get(j))
                    ? lcs[i + 1][j + 1] + 1
                    : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
            }
        }

        List<Map<String, Object>> ops = new ArrayList<>();
        int i = 0;
        int j = 0;
        while (i < n && j < m) {
            if (before.get(i).equals(after.get(j))) {
                ops.add(op("equal", before.get(i), i + 1, j + 1));
                i++;
                j++;
            } else if (lcs[i + 1][j] >= lcs[i][j + 1]) {
                ops.add(op("remove", before.get(i), i + 1, null));
                removed++;
                i++;
            } else {
                ops.add(op("add", after.get(j), null, j + 1));
                added++;
                j++;
            }
        }
        while (i < n) {
            ops.add(op("remove", before.get(i), i + 1, null));
            removed++;
            i++;
        }
        while (j < m) {
            ops.add(op("add", after.get(j), null, j + 1));
            added++;
            j++;
        }

        // Keep only the changed lines plus `context` neighbours on BOTH sides. Marking by
        // proximity (instead of "anything within context of the last kept line") is what
        // keeps an unchanged file from emitting every line as context.
        boolean[] keep = new boolean[ops.size()];
        for (int k = 0; k < ops.size(); k++) {
            if (!"equal".equals(ops.get(k).get("type"))) {
                int from = Math.max(0, k - context);
                int to = Math.min(ops.size() - 1, k + context);
                for (int idx = from; idx <= to; idx++) {
                    keep[idx] = true;
                }
            }
        }
        List<Map<String, Object>> lines = new ArrayList<>();
        for (int k = 0; k < ops.size(); k++) {
            if (keep[k]) {
                lines.add(ops.get(k));
            }
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("added", added);
        result.put("removed", removed);
        result.put("changed", added + removed > 0);
        result.put("lines", lines);
        result.put("previousHash", previous.hash());
        result.put("currentHash", hashOf(currentCode));
        result.put("previousTimestamp", previous.timestamp());
        return result;
    }

    private Map<String, Object> op(String type, String text, Integer beforeLine, Integer afterLine) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("type", type);
        entry.put("text", text);
        if (beforeLine != null) {
            entry.put("beforeLine", beforeLine);
        }
        if (afterLine != null) {
            entry.put("afterLine", afterLine);
        }
        return entry;
    }

    private List<String> splitLines(String code) {
        List<String> lines = new ArrayList<>();
        if (code == null) {
            return lines;
        }
        for (String line : code.split("\n", -1)) {
            if (lines.size() >= MAX_DIFF_LINES) {
                break;
            }
            lines.add(line);
        }
        return lines;
    }
}
