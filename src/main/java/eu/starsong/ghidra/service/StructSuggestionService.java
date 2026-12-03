package eu.starsong.ghidra.service;

import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Suggest a struct layout from the way a function accesses memory through a base pointer.
 *
 * <p>This is the programmatic form of Ghidra's "auto create structure": every LOAD/STORE
 * whose address is a base pointer plus a constant offset is grouped by that base, and the
 * offsets become candidate fields. It is a heuristic, so the output is a suggestion list
 * (offset, size, access count, type hint) rather than a created type.
 */
public class StructSuggestionService {

    private static final int MAX_BASES = 32;
    private static final int MAX_FIELDS_PER_BASE = 256;

    /** One candidate field. */
    public record FieldSuggestion(int offset, int size, int accesses, String typeHint) {
    }

    /** All accesses seen through one base pointer. */
    public record Suggestion(String base, int totalSize, int accesses, List<FieldSuggestion> fields) {
    }

    /** Mutable per-offset accumulator: the access count is what ranks the fields. */
    private static final class FieldAcc {
        final int offset;
        int size;
        int accesses;
        String typeHint;

        FieldAcc(int offset, int size, String typeHint) {
            this.offset = offset;
            this.size = size;
            this.accesses = 1;
            this.typeHint = typeHint;
        }
    }

    private static final class Accumulator {
        int accesses;
        final Map<Integer, FieldAcc> fields = new LinkedHashMap<>();
    }

    /** Group the memory accesses of a decompiled function by base pointer and offset. */
    public List<Suggestion> suggest(HighFunction highFunction) {
        Map<String, Accumulator> byBase = new LinkedHashMap<>();

        Iterator<PcodeOpAST> it = highFunction.getPcodeOps();
        while (it.hasNext()) {
            PcodeOpAST op = it.next();
            int opcode = op.getOpcode();

            Varnode pointer;
            Varnode value;
            if (opcode == PcodeOp.LOAD) {
                pointer = op.getInput(1);
                value = op.getOutput();
            } else if (opcode == PcodeOp.STORE) {
                pointer = op.getInput(1);
                value = op.getInput(2);
            } else {
                continue;
            }
            if (pointer == null || value == null) {
                continue;
            }

            Resolved resolved = resolveBase(pointer);
            if (resolved == null) {
                continue;
            }

            String baseKey = describeBase(resolved.base);
            Accumulator acc = byBase.computeIfAbsent(baseKey, k -> new Accumulator());
            acc.accesses++;

            int size = Math.max(1, value.getSize());
            String typeHint = typeHintOf(value);
            FieldAcc existing = acc.fields.get(resolved.offset);
            if (existing == null) {
                if (acc.fields.size() < MAX_FIELDS_PER_BASE) {
                    acc.fields.put(resolved.offset, new FieldAcc(resolved.offset, size, typeHint));
                }
            } else {
                // Keep the widest access and the first non-empty type hint, and count every hit.
                existing.accesses++;
                existing.size = Math.max(existing.size, size);
                if (existing.typeHint == null) {
                    existing.typeHint = typeHint;
                }
            }
        }

        List<Suggestion> out = new ArrayList<>();
        for (Map.Entry<String, Accumulator> entry : byBase.entrySet()) {
            if (out.size() >= MAX_BASES) {
                break;
            }
            Accumulator acc = entry.getValue();
            if (acc.fields.isEmpty()) {
                continue;
            }
            List<FieldSuggestion> fields = new ArrayList<>();
            int total = 0;
            for (FieldAcc field : acc.fields.values()) {
                fields.add(new FieldSuggestion(field.offset, field.size, field.accesses, field.typeHint));
                total = Math.max(total, field.offset + field.size);
            }
            fields.sort(Comparator.comparingInt(FieldSuggestion::offset));
            out.add(new Suggestion(entry.getKey(), total, acc.accesses, fields));
        }
        return out;
    }

    private record Resolved(Varnode base, int offset) {
    }

    /**
     * Walk a pointer expression back to its base plus a constant offset. Handles the shapes
     * the decompiler emits for struct access: PTRSUB/INT_ADD with a constant, PTRADD with a
     * constant index and element size, and plain COPY chains.
     */
    private Resolved resolveBase(Varnode pointer) {
        Varnode current = pointer;
        long offset = 0;
        int guard = 0;

        while (current != null && guard++ < 16) {
            PcodeOp def = current.getDef();
            if (def == null) {
                break;
            }
            int opcode = def.getOpcode();
            if (opcode == PcodeOp.COPY) {
                current = def.getInput(0);
                continue;
            }
            if (opcode == PcodeOp.PTRSUB || opcode == PcodeOp.INT_ADD) {
                Varnode addend = def.getInput(1);
                if (addend == null || !addend.isConstant()) {
                    break;
                }
                offset += addend.getOffset();
                current = def.getInput(0);
                continue;
            }
            if (opcode == PcodeOp.PTRADD) {
                Varnode index = def.getInput(1);
                Varnode elementSize = def.getInput(2);
                if (index == null || elementSize == null || !index.isConstant() || !elementSize.isConstant()) {
                    break;
                }
                offset += index.getOffset() * elementSize.getOffset();
                current = def.getInput(0);
                continue;
            }
            break;
        }

        if (current == null) {
            return null;
        }
        return new Resolved(current, (int) offset);
    }

    private String describeBase(Varnode base) {
        HighVariable high = base.getHigh();
        if (high != null && high.getName() != null && !high.getName().isEmpty()) {
            return high.getName();
        }
        if (base.isRegister()) {
            return "register:" + base.getAddress();
        }
        if (base.isConstant()) {
            return "constant:0x" + Long.toHexString(base.getOffset());
        }
        return "varnode:" + base.getAddress() + "+" + base.getSize();
    }

    private String typeHintOf(Varnode value) {
        HighVariable high = value.getHigh();
        if (high != null && high.getDataType() != null) {
            return high.getDataType().getName();
        }
        return value.isConstant() ? "constant" : null;
    }
}
