package eu.starsong.ghidra.service;

import eu.starsong.ghidra.util.TransactionHelper;
import ghidra.program.model.listing.Program;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Apply many analysis edits in ONE Ghidra transaction.
 *
 * <p>Today each rename/comment/type change costs its own request and its own transaction;
 * on a large binary a batch of hundreds of edits is both slow and impossible to roll back
 * as a unit. Here the whole batch runs inside a single outer transaction, so with
 * {@code stopOnError} (the default) the first failure rolls everything back.
 */
public class BatchService {

    /** Outcome of a single operation. */
    public record OpResult(int index, String op, boolean ok, String error, Object result) {
    }

    /**
     * Outcome of the batch.
     *
     * @param rolledBack true when a failure aborted the batch and nothing was applied
     */
    public record BatchResult(int applied, int failed, boolean rolledBack, List<OpResult> results) {
    }

    private static final int MAX_OPERATIONS = 500;

    private final FunctionService functionService = new FunctionService();
    private final DataService dataService = new DataService();
    private final StructService structService = new StructService();
    private final MemoryService memoryService = new MemoryService();
    private final SymbolService symbolService = new SymbolService();

    /** Thrown to abort the outer transaction when an operation fails. */
    static final class BatchAborted extends RuntimeException {
        final transient List<OpResult> results;
        final int applied;

        BatchAborted(List<OpResult> results, int applied) {
            super("batch aborted");
            this.results = results;
            this.applied = applied;
        }
    }

    /**
     * Map the failure that ended the outer transaction to the documented rollback payload,
     * or null when the failure is not a batch abort and must propagate.
     *
     * <p>TransactionHelper rethrows runtime failures as-is (so a NotFoundException inside a
     * transaction still maps to 404), which means the abort arrives either as the exception
     * itself or wrapped in a TransactionException. Both mean the same thing: the outer
     * transaction rolled back, so nothing was applied.
     */
    static BatchResult rollbackPayload(Throwable failure) {
        if (failure instanceof BatchAborted aborted) {
            return new BatchResult(0, aborted.results.size(), true, aborted.results);
        }
        if (failure instanceof TransactionHelper.TransactionException wrapped
                && wrapped.getCause() instanceof BatchAborted aborted) {
            return new BatchResult(0, aborted.results.size(), true, aborted.results);
        }
        return null;
    }

    /**
     * Run a batch of operations.
     *
     * <p>With {@code stopOnError} (the default) the first failure aborts the outer
     * transaction, so the batch is all-or-nothing and {@code rolledBack} is true.
     *
     * <p>With {@code stopOnError=false} the batch keeps going and reports per-operation
     * errors, but be aware that Ghidra does not roll back a nested transaction
     * independently: an operation that fails half-way can leave its partial change in the
     * program. Use the default when atomicity matters.
     *
     * @param stopOnError when true (default), the first failure rolls the whole batch back
     */
    public BatchResult run(Program program, List<Map<String, Object>> operations, boolean stopOnError)
            throws Exception {
        if (operations == null || operations.isEmpty()) {
            throw new IllegalArgumentException("operations is required and must not be empty");
        }
        if (operations.size() > MAX_OPERATIONS) {
            throw new IllegalArgumentException("Too many operations (max " + MAX_OPERATIONS + ")");
        }

        try {
            return TransactionHelper.executeInTransaction(program,
                "Batch (" + operations.size() + " operations)", () -> {
                    List<OpResult> results = new ArrayList<>();
                    int applied = 0;
                    for (int i = 0; i < operations.size(); i++) {
                        Map<String, Object> operation = operations.get(i);
                        String name = operation.get("op") == null ? null : String.valueOf(operation.get("op"));
                        try {
                            Object result = dispatch(program, name, operation);
                            results.add(new OpResult(i, name, true, null, result));
                            applied++;
                        } catch (Exception e) {
                            String message = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
                            results.add(new OpResult(i, name, false, message, null));
                            if (stopOnError) {
                                throw new BatchAborted(results, applied);
                            }
                        }
                    }
                    int failed = (int) results.stream().filter(r -> !r.ok()).count();
                    return new BatchResult(applied, failed, false, results);
                });
        } catch (RuntimeException | TransactionHelper.TransactionException e) {
            BatchResult payload = rollbackPayload(e);
            if (payload != null) {
                return payload;
            }
            throw e;
        }
    }

    private Object dispatch(Program program, String op, Map<String, Object> args) throws Exception {
        if (op == null || op.isEmpty()) {
            throw new IllegalArgumentException("op is required");
        }
        switch (op) {
            case "rename_function":
                return functionService.rename(program, str(args, "address"), str(args, "new_name"));
            case "set_function_comment":
                return functionService.setComment(program, str(args, "address"), str(args, "comment"));
            case "set_function_signature":
                return functionService.setSignature(program, str(args, "address"), str(args, "signature"));
            case "create_function":
                return functionService.create(program, str(args, "address"), str(args, "name"));
            case "delete_function":
                functionService.delete(program, str(args, "address"));
                return Map.of("deleted", true);
            case "rename_data":
                return dataService.renameLabel(program, str(args, "address"), str(args, "name"));
            case "set_data_type":
                return dataService.setDataType(program, str(args, "address"), str(args, "data_type"));
            case "rename_symbol":
                return symbolService.rename(program, str(args, "address"), str(args, "new_name"));
            case "delete_symbol":
                symbolService.delete(program, str(args, "address"));
                return Map.of("deleted", true);
            case "create_struct":
                return structService.create(program, str(args, "name"), str(args, "category"),
                    intOrNull(args, "size"), str(args, "description"));
            case "add_struct_field":
                return structService.addField(program, str(args, "struct_name"), str(args, "field_name"),
                    str(args, "field_type"), intOrNull(args, "offset"), str(args, "comment"));
            case "delete_struct":
                structService.delete(program, str(args, "name"));
                return Map.of("deleted", true);
            case "set_comment":
                memoryService.setComment(program, str(args, "address"), str(args, "comment_type"),
                    str(args, "comment"));
                return Map.of("set", true);
            case "write_memory":
                return Map.of("bytesWritten",
                    memoryService.writeBytes(program, str(args, "address"), str(args, "bytes")));
            default:
                throw new IllegalArgumentException("Unknown operation: " + op);
        }
    }

    private static String str(Map<String, Object> args, String key) {
        Object value = args.get(key);
        return value == null ? null : String.valueOf(value);
    }

    private static Integer intOrNull(Map<String, Object> args, String key) {
        Object value = args.get(key);
        if (value == null) {
            return null;
        }
        if (value instanceof Number number) {
            return number.intValue();
        }
        try {
            return Integer.valueOf(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " must be an integer");
        }
    }
}
