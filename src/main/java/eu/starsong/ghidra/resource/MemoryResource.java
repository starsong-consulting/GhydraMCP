package eu.starsong.ghidra.resource;

import eu.starsong.ghidra.dto.MemoryBlockDto;
import eu.starsong.ghidra.hateoas.Links;
import eu.starsong.ghidra.hateoas.Paginator;
import eu.starsong.ghidra.hateoas.Response;
import eu.starsong.ghidra.server.GhidraContext;
import eu.starsong.ghidra.server.Resource;
import eu.starsong.ghidra.service.MemoryService;
import io.javalin.Javalin;
import io.javalin.http.Context;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * REST resource for /memory endpoints.
 */
public class MemoryResource implements Resource {

    private final MemoryService memoryService;

    public MemoryResource() {
        this.memoryService = new MemoryService();
    }

    @Override
    public void register(Javalin app, Function<Context, GhidraContext> contextFactory) {
        // /memory/search must register before /memory/{address}, otherwise Javalin
        // routes "search" as an address literal.
        app.get("/memory", ctx -> listBlocks(contextFactory.apply(ctx)));
        app.get("/memory/search", ctx -> searchMemory(contextFactory.apply(ctx)));
        app.get("/memory/{address}/comments/{type}", ctx -> getComment(contextFactory.apply(ctx)));
        app.post("/memory/{address}/comments/{type}", ctx -> setComment(contextFactory.apply(ctx)));
        app.get("/memory/{address}/disassembly", ctx -> disassembly(contextFactory.apply(ctx)));
        app.get("/memory/{address}", ctx -> readMemory(contextFactory.apply(ctx)));
    }

    /** Upper bound for counting instructions at an address; beyond it the total is capped. */
    private static final int HARD_CAP = 100_000;

    private void disassembly(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        var pagination = ctx.pagination();
        // long sum then clamp: offset has no upper bound, so int addition could overflow
        // negative and turn into an unbounded instruction dump downstream. One extra item
        // is requested so a next link exists whenever more instructions follow.
        int budget = (int) Math.min((long) pagination.offset() + pagination.limit() + 1, HARD_CAP);
        List<eu.starsong.ghidra.dto.DisassemblyInstructionDto> instructions =
            memoryService.disassembleAt(program, address, budget);
        // Publish the REAL total (or a flagged cap), not the collected budget: the budget
        // made meta.total grow with the requested offset and suppressed the next link.
        int total = memoryService.countInstructionsAt(program, address, HARD_CAP);
        boolean truncated = total > HARD_CAP;
        var result = Paginator.paginateWithTotal(instructions, total, pagination,
            "/memory/" + address + "/disassembly");
        ctx.json(result.toResponse(ctx.ctx(), ctx.port())
            .meta("truncated", truncated)
            .link("memory", "/memory/{}", address)
            .build());
    }

    private void getComment(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        String type = ctx.pathParam("type");
        String comment = memoryService.getComment(program, address, type);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("address", address);
        result.put("comment_type", type);
        result.put("comment", comment != null ? comment : "");
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
            .self("/memory/{}/comments/{}", address, type)
            .link("memory", "/memory/{}", address)
            .build());
    }

    private void setComment(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        String type = ctx.pathParam("type");
        CommentRequest req = ctx.bodyAsClass(CommentRequest.class);
        if (req.comment == null) {
            throw new IllegalArgumentException("comment is required");
        }
        try {
            memoryService.setComment(program, address, type, req.comment);
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("address", address);
            result.put("comment_type", type);
            result.put("comment", req.comment);
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
                .self("/memory/{}/comments/{}", address, type)
                .link("memory", "/memory/{}", address)
                .build());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to set comment: " + e.getMessage(), e);
        }
    }

    private static class CommentRequest {
        public String comment;
    }

    /**
     * GET /memory - List all memory blocks
     */
    private void listBlocks(GhidraContext ctx) {
        var program = ctx.requireProgram();

        List<MemoryBlockDto> blocks = memoryService.listBlocks(program);

        var result = Paginator.paginate(blocks, ctx.pagination(), "/memory")
            .withItemLinks(block -> Links.builder()
                .self("/memory/{}", block.start())
                .build());

        ctx.json(result.toResponse(ctx.ctx(), ctx.port())
            .link("program", "/program")
            .link("segments", "/segments")
            .build());
    }

    /**
     * GET /memory/{address} - Read memory at address
     */
    private void readMemory(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        int length = ctx.queryParamAsInt("length", 256);
        String format = ctx.queryParam("format", "hex");

        if (length <= 0) {
            throw new IllegalArgumentException("length must be positive");
        }
        // Limit read size
        if (length > 4096) {
            length = 4096;
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("address", address);
        result.put("length", length);

        if ("hex".equals(format)) {
            String hex = memoryService.readBytesAsHex(program, address, length);
            result.put("hex", hex);
        } else {
            byte[] bytes = memoryService.readBytes(program, address, length);
            int[] byteArray = new int[bytes.length];
            for (int i = 0; i < bytes.length; i++) {
                byteArray[i] = bytes[i] & 0xff;
            }
            result.put("bytes", byteArray);
        }

        // Get block info
        try {
            MemoryBlockDto block = memoryService.getBlockContaining(program, address);
            result.put("block", block.name());
            result.put("permissions", block.permissions());
        } catch (Exception e) {
            // Ignore if can't get block info
        }

        ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
            .self("/memory/{}?length={}", address, length)
            .link("memory", "/memory")
            .build());
    }

    /**
     * GET /memory/search - Search for bytes in memory
     */
    private void searchMemory(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String hexPattern = ctx.queryParam("pattern");
        int maxResults = ctx.queryParamAsInt("max", 100);

        if (hexPattern == null || hexPattern.isEmpty()) {
            throw new IllegalArgumentException("pattern query parameter is required");
        }

        // Parse hex string to bytes
        byte[] pattern = hexStringToBytes(hexPattern);

        List<String> results = memoryService.searchBytes(program, pattern, maxResults);

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("pattern", hexPattern);
        data.put("matches", results);
        data.put("count", results.size());

        ctx.json(Response.ok(ctx.ctx(), ctx.port(), data)
            .self("/memory/search?pattern={}", hexPattern)
            .link("memory", "/memory")
            .build());
    }

    private byte[] hexStringToBytes(String hex) {
        hex = hex.replaceAll("\\s", "");
        if (hex.isEmpty()) {
            throw new IllegalArgumentException("pattern must not be empty");
        }
        if (hex.length() % 2 != 0) {
            throw new IllegalArgumentException("pattern must have an even number of hex digits");
        }
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int hi = Character.digit(hex.charAt(i), 16);
            int lo = Character.digit(hex.charAt(i + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("pattern contains a non-hex character at position " + i);
            }
            data[i / 2] = (byte) ((hi << 4) + lo);
        }
        return data;
    }
}
