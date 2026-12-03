package eu.starsong.ghidra.util;

import eu.starsong.ghidra.server.GhydraServer;
import org.junit.Test;

import java.io.IOException;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Pure-logic tests for how a failure raised inside a transaction reaches the HTTP layer.
 * No live Program is needed: only the classification helper is exercised.
 *
 * <p>The contract these tests pin: a runtime failure keeps its own type so the dedicated
 * Javalin mappers classify it (404 / 400 / 409); a checked failure stays wrapped in
 * TransactionException and becomes a 500.
 */
public class TransactionHelperTest {

    @Test
    public void runtimeFailuresKeepTheirOwnType() {
        assertTrue(TransactionHelper.isClientFacing(
            new GhydraServer.NotFoundException("Struct not found: Foo", "STRUCT_NOT_FOUND")));
        assertTrue(TransactionHelper.isClientFacing(new GhydraServer.BadRequestException("bad body")));
        assertTrue(TransactionHelper.isClientFacing(
            new GhydraServer.ConflictException("still referenced", "STRUCT_IN_USE")));
        assertTrue(TransactionHelper.isClientFacing(new IllegalArgumentException("bad address")));
        assertTrue(TransactionHelper.isClientFacing(new IllegalStateException("transaction aborted")));
    }

    @Test
    public void checkedFailuresAreWrapped() {
        assertFalse(TransactionHelper.isClientFacing(new IOException("disk")));
        assertFalse(TransactionHelper.isClientFacing(new Exception("plain checked failure")));
        assertFalse(TransactionHelper.isClientFacing(
            new TransactionHelper.TransactionException("already wrapped")));
    }
}
