package eu.starsong.ghidra.resource;

import eu.starsong.ghidra.hateoas.Links;
import eu.starsong.ghidra.hateoas.Paginator;
import eu.starsong.ghidra.hateoas.Response;
import eu.starsong.ghidra.server.GhidraContext;
import eu.starsong.ghidra.server.GhydraServer.ConflictException;
import eu.starsong.ghidra.server.GhydraServer.NotFoundException;
import eu.starsong.ghidra.server.Resource;
import eu.starsong.ghidra.service.MemoryService;
import eu.starsong.ghidra.service.SaveService;
import eu.starsong.ghidra.util.GhidraSwing;
import ghidra.app.services.ProgramManager;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;
import io.javalin.Javalin;
import io.javalin.http.Context;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * REST resource for /program and /programs endpoints.
 */
public class ProgramResource implements Resource {

    private static final String PROGRAMS_PREFIX = "/programs/";

    private final MemoryService memoryService = new MemoryService();
    private final SaveService saveService = new SaveService();

    @Override
    public void register(Javalin app, Function<Context, GhidraContext> contextFactory) {
        app.get("/program", ctx -> getCurrentProgram(contextFactory.apply(ctx)));
        app.get("/programs", ctx -> listPrograms(contextFactory.apply(ctx)));
        // Registration order matters: Javalin matches in order, so /programs/current has to
        // win over the /programs/* wildcard that carries ids containing "/".
        app.get("/programs/current", ctx -> getCurrentProgram(contextFactory.apply(ctx)));
        app.get("/programs/*", ctx -> getProgramById(contextFactory.apply(ctx)));
        app.delete("/programs/*", ctx -> closeProgramById(contextFactory.apply(ctx)));
        app.patch("/programs/current/memory/{address}", ctx -> writeMemory(contextFactory.apply(ctx)));
        // Persist analysis. ?all=true saves every open program with unsaved changes.
        app.post("/program/save", ctx -> saveProgram(contextFactory.apply(ctx)));
        app.post("/programs/save", ctx -> saveProgram(contextFactory.apply(ctx)));
        // Undo/redo of the analysis database, so an agent can revert a whole session.
        app.get("/program/undo-state", ctx -> undoState(contextFactory.apply(ctx)));
        app.post("/program/undo", ctx -> undo(contextFactory.apply(ctx)));
        app.post("/program/redo", ctx -> redo(contextFactory.apply(ctx)));
    }

    private void saveProgram(GhidraContext ctx) {
        boolean all = "true".equalsIgnoreCase(ctx.queryParam("all"));
        try {
            Object result = all
                ? saveService.saveAllChanged(ctx.tool())
                : saveService.save(ctx.requireProgram());
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
                .self("/program/save")
                .link("program", "/program")
                .build());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to save program: " + e.getMessage(), e);
        }
    }

    private void writeMemory(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        MemoryWriteRequest req = ctx.bodyAsClass(MemoryWriteRequest.class);
        try {
            int written = memoryService.writeBytes(program, address, req.bytes);
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), Map.of(
                    "address", address,
                    "bytesWritten", written))
                .self("/programs/current/memory/{}", address)
                .link("memory", "/memory/{}", address)
                .build());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to write memory: " + e.getMessage(), e);
        }
    }

    private static class MemoryWriteRequest {
        public String bytes;
        public String format; // unused in simple hex-only handler
    }

    /**
     * GET /program or /programs/current - Get current program info
     */
    private void getCurrentProgram(GhidraContext ctx) {
        Program program = ctx.requireProgram();
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), programSnapshot(program))
            .self("/program")
            .link("functions", "/functions")
            .link("symbols", "/symbols")
            .link("data", "/data")
            .link("strings", "/strings")
            .link("segments", "/segments")
            .link("memory", "/memory")
            .link("xrefs", "/xrefs")
            .link("analysis", "/analysis/status")
            .link("programs", "/programs")
            .link("undo-state", "/program/undo-state")
            .build());
    }

    /**
     * Full snapshot of an open program.
     *
     * <p>Assembling it touches many DB facets (language, compiler, address factory,
     * function manager, symbol table, memory blocks), so the whole build runs on the EDT
     * and the compound read cannot interleave with UI activity.
     */
    private Map<String, Object> programSnapshot(Program program) {
        return GhidraSwing.runRead(() -> {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("name", program.getName());
            d.put("programId", programIdOf(program));
            d.put("path", program.getExecutablePath());
            d.put("language", program.getLanguageID().getIdAsString());
            d.put("languageId", program.getLanguageID().getIdAsString());
            d.put("compiler", program.getCompilerSpec().getCompilerSpecID().getIdAsString());
            d.put("compilerSpecId", program.getCompilerSpec().getCompilerSpecID().getIdAsString());
            d.put("processor", program.getLanguage().getProcessor().toString());
            d.put("addressSize", program.getAddressFactory().getDefaultAddressSpace().getSize());
            d.put("minAddress", program.getMinAddress().toString());
            d.put("maxAddress", program.getMaxAddress().toString());
            d.put("imageBase", program.getImageBase().toString());
            d.put("creationDate", program.getCreationDate().toString());
            d.put("changed", program.isChanged());

            Map<String, Object> stats = new LinkedHashMap<>();
            stats.put("functionCount", program.getFunctionManager().getFunctionCount());
            stats.put("symbolCount", program.getSymbolTable().getNumSymbols());
            stats.put("memoryBlockCount", program.getMemory().getBlocks().length);
            d.put("statistics", stats);
            return d;
        });
    }

    /**
     * GET /programs - List the programs in the project, with filters and pagination.
     *
     * <p>Each entry carries the {@code programId} that {@code GET /programs/{id}} and
     * {@code DELETE /programs/{id}} accept, plus whether the program is currently open.
     */
    private void listPrograms(GhidraContext ctx) {
        List<Map<String, Object>> programs = new ArrayList<>();
        Project project = ctx.project();
        if (project != null) {
            collectPrograms(project.getProjectData().getRootFolder(), programs, "", ctx);
        }

        String projectFilter = ctx.queryParam("project");
        if (projectFilter != null && !projectFilter.isEmpty()) {
            String wanted = projectFilter.trim();
            programs = programs.stream().filter(p -> wanted.equals(p.get("project"))).toList();
        }

        String nameContains = ctx.queryParam("name_contains");
        if (nameContains != null && !nameContains.isEmpty()) {
            String lower = nameContains.toLowerCase();
            programs = programs.stream()
                .filter(p -> String.valueOf(p.get("name")).toLowerCase().contains(lower))
                .toList();
        }

        var result = Paginator.paginate(programs, ctx.pagination(),
                Paginator.withFilters("/programs", "project", projectFilter, "name_contains", nameContains))
            .withItemLinks(p -> Links.builder()
                .self("/programs/{}", p.get("programId"))
                .build());

        ctx.json(result.toResponse(ctx.ctx(), ctx.port())
            .link("current", "/programs/current")
            .link("root", "/")
            .build());
    }

    private void collectPrograms(DomainFolder folder, List<Map<String, Object>> programs, String path,
                                 GhidraContext ctx) {
        Project project = ctx.project();
        String projectName = project != null ? project.getName() : "";

        for (DomainFile file : folder.getFiles()) {
            String contentType = file.getContentType();
            if (!"Program".equals(contentType)) {
                continue;
            }
            Map<String, Object> info = new LinkedHashMap<>();
            info.put("name", file.getName());
            info.put("path", path + "/" + file.getName());
            info.put("programId", projectName + ":" + file.getPathname());
            info.put("project", projectName);
            info.put("contentType", contentType);
            info.put("version", file.getVersion());
            info.put("readOnly", file.isReadOnly());
            info.put("isOpen", isOpen(ctx, file));
            programs.add(info);
        }

        for (DomainFolder subfolder : folder.getFolders()) {
            collectPrograms(subfolder, programs, path + "/" + subfolder.getName(), ctx);
        }
    }

    /**
     * GET /programs/{id} - Program by id, where id is "current", a programId
     * ("project:/path/file"), a project path, or a unique file name.
     *
     * <p>An open program answers with the full snapshot; a program that is only in the
     * project answers with its file entry (there is no Program object to inspect).
     */
    private void getProgramById(GhidraContext ctx) {
        String id = programIdFromPath(ctx);
        if ("current".equals(id)) {
            getCurrentProgram(ctx);
            return;
        }

        Program open = findOpenProgram(ctx, id);
        if (open != null) {
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), programSnapshot(open))
                .self("/programs/{}", id)
                .link("programs", "/programs")
                .linkWithMethod("close", "/programs/{}", "DELETE", id)
                .build());
            return;
        }

        Map<String, Object> info = findProgramInfo(ctx, id);
        if (info == null) {
            throw new NotFoundException("Program not found: " + id, "PROGRAM_NOT_FOUND");
        }
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), info)
            .self("/programs/{}", id)
            .link("programs", "/programs")
            .build());
    }

    /**
     * DELETE /programs/{id} - Close an open program.
     *
     * <p>Answers 409 when the program has unsaved changes unless {@code ?force=true}:
     * closing a program with unsaved work would discard it silently.
     */
    private void closeProgramById(GhidraContext ctx) {
        String id = programIdFromPath(ctx);
        boolean force = "true".equalsIgnoreCase(ctx.queryParam("force"));

        ProgramManager pm = programManager(ctx);
        if (pm == null) {
            throw new IllegalStateException("ProgramManager service not available");
        }

        Program target = "current".equals(id) ? ctx.program() : findOpenProgram(ctx, id);
        if (target == null) {
            throw new NotFoundException("No open program matches id: " + id, "PROGRAM_NOT_OPEN");
        }

        // Capture what the response needs before closing: the Program object is unusable
        // afterwards.
        final Program toClose = target;
        final String closedId = programIdOf(toClose);
        final String closedName = toClose.getName();

        boolean closed = GhidraSwing.runOnEdt(() -> pm.closeProgram(toClose, force));
        if (!closed) {
            throw new ConflictException(
                "Program has unsaved changes; save it first or retry with ?force=true",
                "PROGRAM_HAS_UNSAVED_CHANGES");
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("closed", true);
        result.put("programId", closedId);
        result.put("name", closedName);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
            .self("/programs/{}", id)
            .link("programs", "/programs")
            .build());
    }

    /**
     * GET /program/undo-state - What can be undone/redone, with the transaction names.
     *
     * <p>Ghidra exposes no named-checkpoint API in 11.x/12.x; the undo stack entries are
     * the transaction names our own services write ("Rename Function", "Create Struct X"),
     * which makes them a usable checkpoint list.
     */
    private void undoState(GhidraContext ctx) {
        Program program = ctx.requireProgram();
        Map<String, Object> state = GhidraSwing.runRead(() -> {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("canUndo", program.canUndo());
            d.put("canRedo", program.canRedo());
            d.put("undoName", program.getUndoName());
            d.put("redoName", program.getRedoName());
            d.put("undoStack", program.getAllUndoNames());
            d.put("redoStack", program.getAllRedoNames());
            return d;
        });
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), state)
            .self("/program/undo-state")
            .link("program", "/program")
            .linkWithMethod("undo", "/program/undo", "POST")
            .linkWithMethod("redo", "/program/redo", "POST")
            .build());
    }

    /** POST /program/undo - Undo up to ?steps= transactions (default 1). */
    private void undo(GhidraContext ctx) {
        Program program = ctx.requireProgram();
        int steps = Math.max(1, ctx.queryParamAsInt("steps", 1));
        Map<String, Object> result = applyUndoRedo(program, steps, true);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
            .self("/program/undo")
            .link("undo-state", "/program/undo-state")
            .build());
    }

    /** POST /program/redo - Redo up to ?steps= transactions (default 1). */
    private void redo(GhidraContext ctx) {
        Program program = ctx.requireProgram();
        int steps = Math.max(1, ctx.queryParamAsInt("steps", 1));
        Map<String, Object> result = applyUndoRedo(program, steps, false);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
            .self("/program/redo")
            .link("undo-state", "/program/undo-state")
            .build());
    }

    private Map<String, Object> applyUndoRedo(Program program, int steps, boolean undoDirection) {
        return GhidraSwing.runOnEdt(() -> {
            List<String> applied = new ArrayList<>();
            try {
                for (int i = 0; i < steps; i++) {
                    if (undoDirection) {
                        if (!program.canUndo()) {
                            break;
                        }
                        applied.add(program.getUndoName());
                        program.undo();
                    } else {
                        if (!program.canRedo()) {
                            break;
                        }
                        applied.add(program.getRedoName());
                        program.redo();
                    }
                }
            } catch (Exception e) {
                throw new RuntimeException(
                    (undoDirection ? "Undo" : "Redo") + " failed after " + applied.size() + " step(s)", e);
            }
            Map<String, Object> d = new LinkedHashMap<>();
            d.put(undoDirection ? "undone" : "redone", applied);
            d.put("canUndo", program.canUndo());
            d.put("canRedo", program.canRedo());
            return d;
        });
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * Extract the program id from a /programs/* path. The raw path may still be
     * percent-encoded (a client that quotes the id), so it is decoded when needed; the
     * wildcard keeps ids containing "/" addressable.
     */
    private String programIdFromPath(GhidraContext ctx) {
        String path = ctx.path();
        if (path == null || path.length() <= PROGRAMS_PREFIX.length()) {
            throw new IllegalArgumentException("A program id is required: /programs/{id}");
        }
        String raw = path.substring(PROGRAMS_PREFIX.length());
        if (raw.indexOf('%') >= 0) {
            raw = URLDecoder.decode(raw, StandardCharsets.UTF_8);
        }
        return raw;
    }

    private ProgramManager programManager(GhidraContext ctx) {
        return ctx.tool() != null ? ctx.tool().getService(ProgramManager.class) : null;
    }

    /** The "project:/path" id shape the API publishes for a program. */
    private String programIdOf(Program program) {
        DomainFile file = program.getDomainFile();
        String projectName = file.getProjectLocator() != null ? file.getProjectLocator().getName() : "";
        return projectName + ":" + file.getPathname();
    }

    private Program findOpenProgram(GhidraContext ctx, String id) {
        ProgramManager pm = programManager(ctx);
        if (pm == null) {
            return null;
        }
        for (Program p : pm.getAllOpenPrograms()) {
            if (id.equals(programIdOf(p))) {
                return p;
            }
        }
        return null;
    }

    private Map<String, Object> findProgramInfo(GhidraContext ctx, String id) {
        Project project = ctx.project();
        if (project == null) {
            return null;
        }
        List<Map<String, Object>> all = new ArrayList<>();
        collectPrograms(project.getProjectData().getRootFolder(), all, "", ctx);
        for (Map<String, Object> info : all) {
            if (id.equals(info.get("programId")) || id.equals(info.get("path")) || id.equals(info.get("name"))) {
                return info;
            }
        }
        return null;
    }

    private boolean isOpen(GhidraContext ctx, DomainFile file) {
        ProgramManager pm = programManager(ctx);
        if (pm == null) {
            return false;
        }
        for (Program p : pm.getAllOpenPrograms()) {
            if (file.equals(p.getDomainFile())) {
                return true;
            }
        }
        return false;
    }
}
