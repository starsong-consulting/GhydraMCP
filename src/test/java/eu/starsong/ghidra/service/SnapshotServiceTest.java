package eu.starsong.ghidra.service;

import org.junit.Test;

import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Pure-logic tests for the decompile snapshot store and its line diff. No Program needed.
 */
public class SnapshotServiceTest {

    private static final String PROGRAM = "sample.exe@/sample.exe";

    @Test
    public void snapshotRoundTrip() {
        SnapshotService service = new SnapshotService();
        SnapshotService.Snapshot snapshot = service.take(PROGRAM, "main", "0x401000", "int main() {\n}\n");

        assertEquals("main", snapshot.functionName());
        assertEquals("0x401000", snapshot.functionAddress());
        assertEquals(SnapshotService.hashOf("int main() {\n}\n"), snapshot.hash());
        assertTrue(service.get(PROGRAM, "0x401000").isPresent());
        assertFalse(service.get(PROGRAM, "0x402000").isPresent());

        assertTrue(service.clear(PROGRAM, "0x401000"));
        assertFalse(service.get(PROGRAM, "0x401000").isPresent());
    }

    @Test
    public void hashIsStableAndContentSensitive() {
        assertEquals(SnapshotService.hashOf("a\nb\n"), SnapshotService.hashOf("a\nb\n"));
        assertFalse(SnapshotService.hashOf("a\nb\n").equals(SnapshotService.hashOf("a\nB\n")));
        // SHA-256 hex, so a client can compare it directly.
        assertEquals(64, SnapshotService.hashOf("x").length());
    }

    @Test
    public void diffReportsBothHashes() {
        SnapshotService service = new SnapshotService();
        SnapshotService.Snapshot snapshot = service.take(PROGRAM, "main", "0x401000", "a\n");

        Map<String, Object> diff = service.diff(snapshot, "b\n", 0);

        assertEquals(snapshot.hash(), diff.get("previousHash"));
        assertEquals(SnapshotService.hashOf("b\n"), diff.get("currentHash"));
    }

    @Test
    public void identicalCodeHasNoChanges() {
        SnapshotService service = new SnapshotService();
        String code = "int main() {\n  return 0;\n}\n";
        SnapshotService.Snapshot snapshot = service.take(PROGRAM, "main", "0x401000", code);

        Map<String, Object> diff = service.diff(snapshot, code, 3);

        assertEquals(0, diff.get("added"));
        assertEquals(0, diff.get("removed"));
        assertEquals(false, diff.get("changed"));
        assertTrue(((List<?>) diff.get("lines")).isEmpty());
    }

    @Test
    public void addedLineIsReported() {
        SnapshotService service = new SnapshotService();
        SnapshotService.Snapshot snapshot = service.take(PROGRAM, "main", "0x401000", "a\nb\n");

        Map<String, Object> diff = service.diff(snapshot, "a\nb\nc\n", 0);

        assertEquals(1, diff.get("added"));
        assertEquals(0, diff.get("removed"));
        assertEquals(true, diff.get("changed"));
        List<?> lines = (List<?>) diff.get("lines");
        assertEquals(1, lines.size());
        Map<?, ?> entry = (Map<?, ?>) lines.get(0);
        assertEquals("add", entry.get("type"));
        assertEquals("c", entry.get("text"));
        assertEquals(3, entry.get("afterLine"));
    }

    @Test
    public void removedLineIsReported() {
        SnapshotService service = new SnapshotService();
        SnapshotService.Snapshot snapshot = service.take(PROGRAM, "main", "0x401000", "a\nb\nc\n");

        Map<String, Object> diff = service.diff(snapshot, "a\nc\n", 0);

        assertEquals(0, diff.get("added"));
        assertEquals(1, diff.get("removed"));
        List<?> lines = (List<?>) diff.get("lines");
        assertEquals(1, lines.size());
        Map<?, ?> entry = (Map<?, ?>) lines.get(0);
        assertEquals("remove", entry.get("type"));
        assertEquals("b", entry.get("text"));
        assertEquals(2, entry.get("beforeLine"));
    }

    @Test
    public void changedLineBecomesRemovePlusAdd() {
        SnapshotService service = new SnapshotService();
        SnapshotService.Snapshot snapshot = service.take(PROGRAM, "main", "0x401000", "a\nold\n");

        Map<String, Object> diff = service.diff(snapshot, "a\nnew\n", 0);

        assertEquals(1, diff.get("added"));
        assertEquals(1, diff.get("removed"));
        assertEquals(true, diff.get("changed"));
        assertEquals(2, ((List<?>) diff.get("lines")).size());
    }

    @Test
    public void contextLinesAreIncluded() {
        SnapshotService service = new SnapshotService();
        SnapshotService.Snapshot snapshot = service.take(PROGRAM, "main", "0x401000", "a\nb\nc\nd\ne\n");

        Map<String, Object> diff = service.diff(snapshot, "a\nb\nc\nD\ne\n", 1);

        List<?> lines = (List<?>) diff.get("lines");
        // one context line before the change, the remove/add pair, one context line after
        assertEquals(4, lines.size());
        assertEquals("equal", ((Map<?, ?>) lines.get(0)).get("type"));
        assertEquals("remove", ((Map<?, ?>) lines.get(1)).get("type"));
        assertEquals("add", ((Map<?, ?>) lines.get(2)).get("type"));
        assertEquals("equal", ((Map<?, ?>) lines.get(3)).get("type"));
    }

    @Test
    public void storeIsBounded() {
        SnapshotService service = new SnapshotService();
        for (int i = 0; i < 200; i++) {
            service.take(PROGRAM, "fn" + i, "0x40" + i, "code " + i);
        }
        // The oldest entries are dropped; the newest must still be there.
        assertTrue(service.get(PROGRAM, "0x40199").isPresent());
    }
}
