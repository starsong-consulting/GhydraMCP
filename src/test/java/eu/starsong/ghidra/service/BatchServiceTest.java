package eu.starsong.ghidra.service;

import eu.starsong.ghidra.util.TransactionHelper;
import org.junit.Test;

import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Tests the batch rollback contract.
 *
 * <p>A batch whose operation fails must answer with the documented payload
 * ({@code rolledBack: true}, {@code applied: 0} and the per-operation error) instead of
 * letting the abort escape as a 500. The abort can reach the caller in two shapes, because
 * TransactionHelper rethrows runtime failures as-is: the exception itself, or wrapped in a
 * TransactionException. Both must map to the same payload.
 */
public class BatchServiceTest {

    private static BatchService.BatchAborted abort() {
        BatchService.OpResult failed = new BatchService.OpResult(
            0, "rename_function", false, "Invalid address: 0xZZ", null);
        return new BatchService.BatchAborted(List.of(failed), 0);
    }

    @Test
    public void bareAbortMapsToTheRollbackPayload() {
        BatchService.BatchResult result = BatchService.rollbackPayload(abort());

        assertNotNull(result);
        assertTrue(result.rolledBack());
        assertEquals(0, result.applied());
        assertEquals(1, result.results().size());
        assertFalse(result.results().get(0).ok());
        assertEquals("Invalid address: 0xZZ", result.results().get(0).error());
    }

    @Test
    public void wrappedAbortMapsToTheRollbackPayload() {
        TransactionHelper.TransactionException wrapped =
            new TransactionHelper.TransactionException("Operation failed", abort());

        BatchService.BatchResult result = BatchService.rollbackPayload(wrapped);

        assertNotNull(result);
        assertTrue(result.rolledBack());
        assertEquals(1, result.results().size());
    }

    @Test
    public void unrelatedFailurePropagates() {
        assertNull(BatchService.rollbackPayload(new IllegalStateException("program not changeable")));
        assertNull(BatchService.rollbackPayload(
            new TransactionHelper.TransactionException("Operation failed",
                new IllegalArgumentException("bad"))));
    }

    @Test
    public void emptyBatchIsRejectedBeforeTouchingTheProgram() {
        BatchService service = new BatchService();
        try {
            service.run(null, List.of(), true);
            fail("an empty batch must be rejected");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("operations"));
        } catch (Exception unexpected) {
            fail("expected IllegalArgumentException, got " + unexpected);
        }
    }
}
