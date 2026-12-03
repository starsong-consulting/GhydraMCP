package eu.starsong.ghidra.service;

import eu.starsong.ghidra.dto.XrefDto;
import eu.starsong.ghidra.util.GhidraSwing;
import eu.starsong.ghidra.util.GhidraUtil;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Service for cross-reference operations.
 */
public class XrefService {

    /**
     * Get references TO an address.
     */
    public List<XrefDto> getReferencesTo(Program program, String addressStr) {
        Address address = GhidraUtil.resolveAddress(program, addressStr);
        if (address == null) {
            throw new IllegalArgumentException("Invalid address: " + addressStr);
        }

        ReferenceManager refMgr = program.getReferenceManager();

        return GhidraSwing.runRead(() -> {
            ReferenceIterator iter = refMgr.getReferencesTo(address);
            List<XrefDto> results = new ArrayList<>();
            while (iter.hasNext()) {
                results.add(XrefDto.from(iter.next(), program));
            }
            return results;
        });
    }

    /**
     * Get references FROM an address.
     */
    public List<XrefDto> getReferencesFrom(Program program, String addressStr) {
        Address address = GhidraUtil.resolveAddress(program, addressStr);
        if (address == null) {
            throw new IllegalArgumentException("Invalid address: " + addressStr);
        }

        ReferenceManager refMgr = program.getReferenceManager();

        return GhidraSwing.runRead(() -> {
            Reference[] refs = refMgr.getReferencesFrom(address);
            return Arrays.stream(refs)
                .map(ref -> XrefDto.from(ref, program))
                .toList();
        });
    }

    /**
     * Get all references with optional filtering.
     */
    public List<XrefDto> getReferences(Program program, String toAddr, String fromAddr, String refType, int limit) {
        List<XrefDto> results = new ArrayList<>();
        boolean hasTo = toAddr != null && !toAddr.isEmpty();
        boolean hasFrom = fromAddr != null && !fromAddr.isEmpty();

        if (hasTo) {
            results.addAll(getReferencesTo(program, toAddr));
        }

        if (hasFrom) {
            List<XrefDto> fromRefs = getReferencesFrom(program, fromAddr);
            if (hasTo) {
                // Intersect when both filters are supplied. Deciding on the request rather
                // than on "results is empty" keeps the to_addr constraint when the
                // destination simply has no references.
                results.retainAll(fromRefs);
            } else {
                results.addAll(fromRefs);
            }
        }

        // Filter by reference type if specified
        if (refType != null && !refType.isEmpty()) {
            String upperType = refType.toUpperCase();
            results = results.stream()
                .filter(xref -> xref.refType().toUpperCase().contains(upperType))
                .toList();
        }

        // Limit results
        if (results.size() > limit) {
            results = results.subList(0, limit);
        }

        return results;
    }

    /**
     * Count the references a query matches WITHOUT building DTOs.
     *
     * <p>Counting through {@link #getReferences} would materialise a DTO (and two function
     * lookups) for every match, turning a cheap page request into a full walk with
     * allocation. Returns {@code cap + 1} when more than {@code cap} matches exist, so the
     * caller can flag truncation.
     */
    public int countReferences(Program program, String toAddr, String fromAddr, String refType, int cap) {
        boolean hasTo = toAddr != null && !toAddr.isEmpty();
        boolean hasFrom = fromAddr != null && !fromAddr.isEmpty();
        String upperType = (refType != null && !refType.isEmpty()) ? refType.toUpperCase() : null;

        Address to = hasTo ? GhidraUtil.resolveAddress(program, toAddr) : null;
        if (hasTo && to == null) {
            throw new IllegalArgumentException("Invalid address: " + toAddr);
        }
        Address from = hasFrom ? GhidraUtil.resolveAddress(program, fromAddr) : null;
        if (hasFrom && from == null) {
            throw new IllegalArgumentException("Invalid address: " + fromAddr);
        }

        ReferenceManager refMgr = program.getReferenceManager();
        final Address toAddress = to;
        final Address fromAddress = from;

        return GhidraSwing.runRead(() -> {
            int count = 0;
            if (hasTo && hasFrom) {
                // Same intersection as getReferences: references from `from` whose
                // destination is `to`.
                for (Reference ref : refMgr.getReferencesFrom(fromAddress)) {
                    if (!ref.getToAddress().equals(toAddress) || !matchesType(ref, upperType)) {
                        continue;
                    }
                    if (++count > cap) {
                        return cap + 1;
                    }
                }
            } else if (hasTo) {
                ReferenceIterator iter = refMgr.getReferencesTo(toAddress);
                while (iter.hasNext()) {
                    if (!matchesType(iter.next(), upperType)) {
                        continue;
                    }
                    if (++count > cap) {
                        return cap + 1;
                    }
                }
            } else if (hasFrom) {
                for (Reference ref : refMgr.getReferencesFrom(fromAddress)) {
                    if (!matchesType(ref, upperType)) {
                        continue;
                    }
                    if (++count > cap) {
                        return cap + 1;
                    }
                }
            }
            return count;
        });
    }

    private boolean matchesType(Reference ref, String upperType) {
        return upperType == null
            || ref.getReferenceType().toString().toUpperCase().contains(upperType);
    }

    /**
     * Get call references to a function.
     */
    public List<XrefDto> getCallsTo(Program program, String addressStr) {
        return getReferencesTo(program, addressStr).stream()
            .filter(xref -> xref.refType().contains("CALL"))
            .toList();
    }

    /**
     * Get call references from a function.
     */
    public List<XrefDto> getCallsFrom(Program program, String addressStr) {
        return getReferencesFrom(program, addressStr).stream()
            .filter(xref -> xref.refType().contains("CALL"))
            .toList();
    }

    /**
     * Get CALL references made anywhere inside a function's body.
     *
     * <p>{@link #getCallsFrom} only inspects a single address — almost never the
     * instruction that makes the call — so callee discovery must scan the body.
     */
    public List<XrefDto> getCallsFromFunction(Program program, ghidra.program.model.listing.Function function) {
        if (function == null) {
            return List.of();
        }
        ReferenceManager refMgr = program.getReferenceManager();
        return GhidraSwing.runRead(() -> {
            List<XrefDto> calls = new ArrayList<>();
            var sources = refMgr.getReferenceSourceIterator(function.getBody(), true);
            while (sources.hasNext()) {
                Address from = sources.next();
                for (Reference ref : refMgr.getReferencesFrom(from)) {
                    if (ref.getReferenceType().isCall()) {
                        calls.add(XrefDto.from(ref, program));
                    }
                }
            }
            return calls;
        });
    }
}
