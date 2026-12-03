package eu.starsong.ghidra.resource;

import eu.starsong.ghidra.hateoas.Response;
import eu.starsong.ghidra.server.GhidraContext;
import eu.starsong.ghidra.server.Resource;
import eu.starsong.ghidra.service.BatchService;
import io.javalin.Javalin;
import io.javalin.http.Context;

import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * REST resource for /batch: many analysis edits in one transaction.
 */
public class BatchResource implements Resource {

    private final BatchService service;

    public BatchResource() {
        this.service = new BatchService();
    }

    public BatchResource(BatchService service) {
        this.service = service;
    }

    @Override
    public void register(Javalin app, Function<Context, GhidraContext> contextFactory) {
        app.post("/batch", ctx -> run(contextFactory.apply(ctx)));
    }

    private void run(GhidraContext ctx) {
        var program = ctx.requireProgram();
        BatchRequest req = ctx.bodyAsClass(BatchRequest.class);
        boolean stopOnError = req.stopOnError == null || req.stopOnError;

        try {
            BatchService.BatchResult result = service.run(program, req.operations, stopOnError);
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
                .self("/batch")
                .link("program", "/program")
                .link("undo-state", "/program/undo-state")
                .build());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Batch failed: " + e.getMessage(), e);
        }
    }

    private static class BatchRequest {
        public List<Map<String, Object>> operations;
        /** Default true: the first failure rolls the whole batch back. */
        public Boolean stopOnError;
    }
}
