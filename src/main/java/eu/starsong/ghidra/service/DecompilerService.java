package eu.starsong.ghidra.service;

import eu.starsong.ghidra.dto.DecompileResultDto;
import eu.starsong.ghidra.server.GhydraServer.NotFoundException;
import eu.starsong.ghidra.util.DecompilerCache;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangNode;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTokenGroup;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Service for decompilation operations.
 */
public class DecompilerService {

    private static final int DEFAULT_TIMEOUT = 60;
    /** Guard rails for the optional syntax tree / address map payloads. */
    private static final int MAX_SYNTAX_TREE_NODES = 5_000;
    private static final int MAX_SYNTAX_TREE_DEPTH = 12;
    private static final int MAX_JOBS = 32;

    /**
     * Per-request decompiler options.
     *
     * @param style         simplification style ("decompile", "normalize", "paramid", "raw"),
     *                      or null for the program default
     * @param syntaxTree    also return the decompiler's token tree
     * @param withAddresses also return a decompiler-line to address map, so a client can
     *                      point at the exact instruction behind a statement
     */
    public record Options(String style, boolean syntaxTree, boolean withAddresses) {
        public static Options defaults() {
            return new Options(null, false, false);
        }
    }

    /** A decompilation running in the background, addressable by id. */
    public static final class Job {
        private final String id;
        private final TaskMonitorAdapter monitor = new TaskMonitorAdapter(true);
        private volatile DecompileResultDto result;
        private volatile String error;
        private volatile boolean done;

        Job(String id) {
            this.id = id;
        }

        public String id() {
            return id;
        }

        public boolean isDone() {
            return done;
        }

        public DecompileResultDto result() {
            return result;
        }

        public String error() {
            return error;
        }

        public boolean isCancelled() {
            return monitor.isCancelled();
        }

        void cancel() {
            monitor.cancel();
        }
    }

    private final FunctionService functionService;
    private final DecompilerCache cache = new DecompilerCache();
    private final Map<String, Job> jobs = new ConcurrentHashMap<>();

    public DecompilerService(FunctionService functionService) {
        this.functionService = functionService;
    }

    public DecompilerService() {
        this.functionService = new FunctionService();
    }

    /**
     * Decompile a function by its address.
     */
    public DecompileResultDto decompile(Program program, String addressStr) {
        return decompile(program, addressStr, DEFAULT_TIMEOUT);
    }

    /**
     * Decompile a function by its address with a custom timeout.
     */
    public DecompileResultDto decompile(Program program, String addressStr, int timeout) {
        return decompile(program, addressStr, timeout, Options.defaults());
    }

    /**
     * Decompile a function by its address with a custom timeout and options.
     */
    public DecompileResultDto decompile(Program program, String addressStr, int timeout, Options options) {
        Function function = functionService.findByAddress(program, addressStr);
        if (function == null) {
            throw new NotFoundException("Function not found at address: " + addressStr, "FUNCTION_NOT_FOUND");
        }
        return decompileFunction(program, function, timeout, options);
    }

    /**
     * Decompile a function by its name.
     */
    public DecompileResultDto decompileByName(Program program, String name) {
        return decompileByName(program, name, DEFAULT_TIMEOUT);
    }

    /**
     * Decompile a function by its name with a custom timeout.
     */
    public DecompileResultDto decompileByName(Program program, String name, int timeout) {
        return decompileByName(program, name, timeout, Options.defaults());
    }

    /**
     * Decompile a function by its name with a custom timeout and options.
     */
    public DecompileResultDto decompileByName(Program program, String name, int timeout, Options options) {
        Function function = functionService.findByName(program, name);
        if (function == null) {
            throw new NotFoundException("Function not found with name: " + name, "FUNCTION_NOT_FOUND");
        }
        return decompileFunction(program, function, timeout, options);
    }

    /**
     * Decompile a Ghidra Function.
     */
    public DecompileResultDto decompileFunction(Program program, Function function, int timeout) {
        return decompileFunction(program, function, timeout, Options.defaults());
    }

    /**
     * Decompile a Ghidra Function with options.
     */
    public DecompileResultDto decompileFunction(Program program, Function function, int timeout, Options options) {
        return decompileFunction(program, function, timeout, options, TaskMonitor.DUMMY);
    }

    /**
     * Decompile a Ghidra Function with options and a cancellation monitor.
     */
    public DecompileResultDto decompileFunction(Program program, Function function, int timeout,
                                                Options options, TaskMonitor monitor) {
        String functionName = function.getName();
        String functionAddress = function.getEntryPoint().toString();
        Options effective = options != null ? options : Options.defaults();

        DecompileResults results = cache.getDecompileResults(
            program, function, timeout, effective.style(), effective.syntaxTree(), monitor);

        if (results == null) {
            return DecompileResultDto.failure(functionName, functionAddress, "Decompilation did not start");
        }
        if (results.isCancelled()) {
            return DecompileResultDto.failure(functionName, functionAddress, "Decompilation cancelled");
        }
        if (!results.decompileCompleted()) {
            String error = results.getErrorMessage();
            if (error == null || error.isEmpty()) {
                error = results.isTimedOut() ? "Decompilation timed out" : "Decompilation did not complete";
            }
            return DecompileResultDto.failure(functionName, functionAddress, error);
        }

        HighFunction highFunction = results.getHighFunction();
        if (highFunction == null) {
            return DecompileResultDto.failure(functionName, functionAddress, "No high-level function available");
        }

        // decompileCompleted() only means a HighFunction or a HighParamID exists; the C
        // markup (getDecompiledFunction) can still be absent, which used to throw an NPE
        // and answer 500 instead of a clean failure body.
        DecompiledFunction decompiled = results.getDecompiledFunction();
        if (decompiled == null) {
            return DecompileResultDto.failure(functionName, functionAddress,
                "No decompiled C output available");
        }

        String decompilation = decompiled.getC();
        if (decompilation == null || decompilation.isEmpty()) {
            return DecompileResultDto.failure(functionName, functionAddress, "Empty decompilation result");
        }

        ClangTokenGroup markup = results.getCCodeMarkup();
        List<Map<String, Object>> syntaxTree = effective.syntaxTree() ? buildSyntaxTree(markup) : null;
        List<Map<String, Object>> addressMap = effective.withAddresses() ? buildAddressMap(markup) : null;

        return DecompileResultDto.rich(functionName, functionAddress, decompilation,
            effective.style() != null ? effective.style() : cache.getDefaultStyle(),
            syntaxTree, addressMap);
    }

    /**
     * Export the SSA P-code of a function: one entry per operation with its address, order,
     * mnemonic, output and inputs.
     */
    public List<Map<String, Object>> getPcode(Program program, String addressStr, int timeout) {
        Function function = functionService.findByAddress(program, addressStr);
        if (function == null) {
            throw new NotFoundException("Function not found at address: " + addressStr, "FUNCTION_NOT_FOUND");
        }
        return getPcode(program, function, timeout);
    }

    /**
     * Export the SSA P-code of a function.
     */
    public List<Map<String, Object>> getPcode(Program program, Function function, int timeout) {
        DecompileResults results = cache.getDecompileResults(program, function, timeout);
        if (results == null || !results.decompileCompleted()) {
            String error = results != null ? results.getErrorMessage() : null;
            throw new IllegalStateException(
                error != null && !error.isEmpty() ? error : "Decompilation did not complete");
        }
        HighFunction highFunction = results.getHighFunction();
        if (highFunction == null) {
            throw new IllegalStateException("No high-level function available");
        }

        List<Map<String, Object>> ops = new ArrayList<>();
        Iterator<PcodeOpAST> it = highFunction.getPcodeOps();
        while (it.hasNext()) {
            PcodeOpAST op = it.next();
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("address", op.getSeqnum().getTarget().toString());
            entry.put("order", op.getSeqnum().getOrder());
            entry.put("op", op.getMnemonic());
            entry.put("output", varnodeToMap(op.getOutput()));
            List<Map<String, Object>> inputs = new ArrayList<>();
            for (int i = 0; i < op.getNumInputs(); i++) {
                inputs.add(varnodeToMap(op.getInput(i)));
            }
            entry.put("inputs", inputs);
            ops.add(entry);
        }
        return ops;
    }

    /**
     * Start a decompilation in the background and return its job handle, so a client does
     * not have to hold a request open for the whole (possibly 20 minute) decompilation.
     */
    public Job startJob(Program program, Function function, int timeout, Options options) {
        String id = UUID.randomUUID().toString();
        Job job = new Job(id);
        jobs.put(id, job);
        pruneJobs();

        Thread worker = new Thread(() -> {
            try {
                job.result = decompileFunction(program, function, timeout, options, job.monitor);
            } catch (Exception e) {
                job.error = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            } finally {
                job.done = true;
            }
        }, "ghydra-decompile-" + id);
        worker.setDaemon(true);
        worker.start();
        return job;
    }

    /** Look up a background job. */
    public Job getJob(String id) {
        return jobs.get(id);
    }

    /** Ask a background job to stop. Returns false when the id is unknown. */
    public boolean cancelJob(String id) {
        Job job = jobs.get(id);
        if (job == null) {
            return false;
        }
        job.cancel();
        return true;
    }

    private void pruneJobs() {
        if (jobs.size() <= MAX_JOBS) {
            return;
        }
        // Drop finished jobs first; if everything is still running, drop the oldest ids.
        List<String> finished = jobs.values().stream().filter(Job::isDone).map(Job::id).toList();
        for (String id : finished) {
            jobs.remove(id);
        }
        if (jobs.size() > MAX_JOBS) {
            List<String> ids = new ArrayList<>(jobs.keySet());
            for (int i = 0; i < ids.size() - MAX_JOBS; i++) {
                jobs.remove(ids.get(i));
            }
        }
    }

    /**
     * Get the high-level function (P-Code) for a function.
     * This is useful for more advanced analysis.
     */
    public HighFunction getHighFunction(Program program, Function function, int timeout) {
        DecompileResults results = cache.getDecompileResults(program, function, timeout);
        return (results != null && results.decompileCompleted()) ? results.getHighFunction() : null;
    }

    /** Release the cached decompiler. Call on shutdown. */
    public void dispose() {
        cache.dispose();
        jobs.clear();
    }

    // -------------------------------------------------------------------------
    // Payload builders
    // -------------------------------------------------------------------------

    private List<Map<String, Object>> buildSyntaxTree(ClangTokenGroup markup) {
        if (markup == null) {
            return List.of();
        }
        int[] budget = {MAX_SYNTAX_TREE_NODES};
        List<Map<String, Object>> roots = new ArrayList<>();
        roots.add(nodeToMap(markup, MAX_SYNTAX_TREE_DEPTH, budget));
        return roots;
    }

    private Map<String, Object> nodeToMap(ClangNode node, int depth, int[] budget) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("type", node instanceof ClangTokenGroup ? "group" : "token");

        Address address = node.getMinAddress();
        if (address != null) {
            entry.put("address", address.toString());
        }

        if (node instanceof ClangToken token) {
            entry.put("text", token.getText());
            PcodeOp op = token.getPcodeOp();
            if (op != null) {
                entry.put("pcode", op.getMnemonic());
            }
            HighVariable high = token.getHighVariable();
            if (high != null && high.getName() != null) {
                entry.put("variable", high.getName());
            }
        }

        if (node instanceof ClangTokenGroup group && depth > 0 && budget[0] > 0) {
            List<Map<String, Object>> children = new ArrayList<>();
            for (int i = 0; i < group.numChildren() && budget[0] > 0; i++) {
                budget[0]--;
                children.add(nodeToMap(group.Child(i), depth - 1, budget));
            }
            entry.put("children", children);
        }
        return entry;
    }

    /**
     * Map every decompiler output line to the address of its first addressable token.
     *
     * <p>{@code line} is the decompiler's own line number (ClangLine), which is what a
     * client needs to point at the instruction behind a statement.
     */
    private List<Map<String, Object>> buildAddressMap(ClangTokenGroup markup) {
        if (markup == null) {
            return List.of();
        }
        Map<Integer, String> firstAddressByLine = new TreeMap<>();
        Iterator<ClangToken> tokens = markup.tokenIterator(true);
        while (tokens.hasNext()) {
            ClangToken token = tokens.next();
            ClangLine line = token.getLineParent();
            if (line == null) {
                continue;
            }
            Address address = token.getMinAddress();
            if (address == null) {
                PcodeOp op = token.getPcodeOp();
                if (op != null) {
                    address = op.getSeqnum().getTarget();
                }
            }
            if (address != null) {
                firstAddressByLine.putIfAbsent(line.getLineNumber(), address.toString());
            }
        }

        List<Map<String, Object>> out = new ArrayList<>();
        for (Map.Entry<Integer, String> e : firstAddressByLine.entrySet()) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("line", e.getKey());
            entry.put("address", e.getValue());
            out.add(entry);
        }
        return out;
    }

    private Map<String, Object> varnodeToMap(Varnode varnode) {
        if (varnode == null) {
            return null;
        }
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("size", varnode.getSize());
        if (varnode.isConstant()) {
            entry.put("constant", varnode.getOffset());
        } else if (varnode.isRegister()) {
            entry.put("register", varnode.getAddress().toString());
        } else if (varnode.isUnique()) {
            entry.put("unique", varnode.getOffset());
        } else {
            entry.put("address", varnode.getAddress().toString());
        }
        HighVariable high = varnode.getHigh();
        if (high != null && high.getName() != null) {
            entry.put("name", high.getName());
        }
        return entry;
    }
}
