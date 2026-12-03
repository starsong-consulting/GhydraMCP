package eu.starsong.ghidra.util;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.framework.model.DomainObjectChangedEvent;
import ghidra.framework.model.DomainObjectListener;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;

/**
 * LRU cache of {@link DecompileResults} keyed by function entry-point address AND the
 * per-request decompiler options, backed by a single long-lived {@link DecompInterface}
 * that is reused across requests (re-opening the program per call is the expensive part of
 * decompilation).
 *
 * <p>Decompilation runs OFF the Swing/EDT thread — the decompiler manages its own threading,
 * so callers must NOT wrap these calls in {@code GhidraSwing.runRead}. Concurrent decompiles
 * are serialised via {@code decompLock}. The cache invalidates itself on any program change
 * (so results are never stale after a rename/retype/patch) and resets when the program
 * switches.
 */
public class DecompilerCache implements DomainObjectListener {

    private static final int MAX_ENTRIES = 50;

    /**
     * The requested options change the output, so they are part of the key: a "paramid"
     * result must never be served for a "normalize" request.
     */
    private record CacheKey(Address entry, String style, boolean syntaxTree) {
    }

    private final Map<CacheKey, DecompileResults> cache;
    private final ReentrantLock decompLock = new ReentrantLock();

    private Program currentProgram;
    private DecompInterface decompiler;
    private String defaultStyle;

    public DecompilerCache() {
        this.cache = Collections.synchronizedMap(
            new LinkedHashMap<CacheKey, DecompileResults>(MAX_ENTRIES + 1, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<CacheKey, DecompileResults> eldest) {
                    return size() > MAX_ENTRIES;
                }
            }
        );
    }

    /**
     * Cached decompile of a function with the program defaults.
     */
    public DecompileResults getDecompileResults(Program program, Function function, int timeout) {
        return getDecompileResults(program, function, timeout, null, false, TaskMonitor.DUMMY);
    }

    /**
     * Cached decompile of a function with per-request options.
     *
     * @param style      decompiler simplification style, or null for the program default
     * @param syntaxTree ask the decompiler for the syntax tree (ClangTokenGroup)
     * @param monitor    cancellation monitor; a cancelled decompile is never cached
     * @throws IllegalArgumentException when the requested style is unknown
     */
    public DecompileResults getDecompileResults(Program program, Function function, int timeout,
                                                String style, boolean syntaxTree, TaskMonitor monitor) {
        if (function == null) {
            return null;
        }
        // Everything (program check, cache lookup, decompile) runs under decompLock.
        // A lock-free fast path raced program switches: thread A could read a cached
        // result keyed by program A's address while thread B was mid-switch to program B,
        // leaving the decompiler attached to a closed program (ClosedException in the field).
        decompLock.lock();
        try {
            ensureProgram(program);
            CacheKey key = new CacheKey(function.getEntryPoint(), style, syntaxTree);
            DecompileResults cached = cache.get(key);
            if (cached != null) {
                return cached;
            }
            ensureDecompiler(program);
            applyOptions(style, syntaxTree);
            DecompileResults results = decompiler.decompileFunction(
                function, timeout, monitor != null ? monitor : TaskMonitor.DUMMY);
            // Cache only results that actually decompiled. A timeout, a cancellation or a
            // transient decompiler failure used to be cached under the entry address, so a
            // later request with a larger timeout got the stale failure back instantly and
            // the function stayed un-decompilable until an unrelated program change.
            if (results != null && results.decompileCompleted()
                    && !results.isTimedOut() && !results.isCancelled()) {
                cache.put(key, results);
            }
            return results;
        } catch (IllegalArgumentException e) {
            // An unknown style is a client error: let it reach the 400 mapper.
            throw e;
        } catch (Exception e) {
            Msg.error(this, "Decompilation failed for " + function.getName(), e);
            return null;
        } finally {
            decompLock.unlock();
        }
    }

    /** The style the decompiler was created with, used to restore the default. */
    public String getDefaultStyle() {
        return defaultStyle;
    }

    private void applyOptions(String style, boolean syntaxTree) {
        if (style != null && !style.isEmpty()) {
            if (!decompiler.setSimplificationStyle(style)) {
                throw new IllegalArgumentException("Unknown decompiler style: " + style);
            }
        } else if (defaultStyle != null) {
            // The interface is shared, so a previous request's style must not leak into a
            // request that asked for the default.
            decompiler.setSimplificationStyle(defaultStyle);
        }
        decompiler.toggleSyntaxTree(syntaxTree);
    }

    /** Drop a single function's cached results (every option combination). */
    public void invalidate(Address functionAddress) {
        cache.keySet().removeIf(key -> key.entry().equals(functionAddress));
    }

    /** Dispose the decompiler and unregister the listener. Call on shutdown. */
    public void dispose() {
        decompLock.lock();
        try {
            cache.clear();
            disposeDecompiler();
            if (currentProgram != null) {
                currentProgram.removeListener(this);
                currentProgram = null;
            }
        } finally {
            decompLock.unlock();
        }
    }

    @Override
    public void domainObjectChanged(DomainObjectChangedEvent ev) {
        // Any program change can invalidate decompiled output; clear conservatively. This is
        // also what makes a patch visible: writing bytes fires a domain change, so the next
        // decompile re-runs against the patched code.
        cache.clear();
    }

    private void ensureProgram(Program program) {
        if (program == currentProgram) {
            return;
        }
        decompLock.lock();
        try {
            if (program == currentProgram) {
                return;
            }
            cache.clear();
            disposeDecompiler();
            if (currentProgram != null) {
                currentProgram.removeListener(this);
            }
            currentProgram = program;
            if (currentProgram != null) {
                currentProgram.addListener(this);
            }
        } finally {
            decompLock.unlock();
        }
    }

    private void ensureDecompiler(Program program) {
        if (decompiler != null) {
            return;
        }
        decompiler = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        options.grabFromProgram(program);
        decompiler.setOptions(options);
        decompiler.openProgram(program);
        defaultStyle = decompiler.getSimplificationStyle();
    }

    private void disposeDecompiler() {
        if (decompiler != null) {
            try {
                decompiler.dispose();
            } catch (Exception e) {
                Msg.warn(this, "Error disposing decompiler", e);
            }
            decompiler = null;
            defaultStyle = null;
        }
    }
}
