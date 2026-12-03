package eu.starsong.ghidra.dto;

import java.util.List;
import java.util.Map;

/**
 * Data transfer object for decompilation results.
 *
 * <p>{@code style}, {@code syntaxTree} and {@code addressMap} are only populated when the
 * request asked for them; they are additive, so a client that reads only
 * {@code decompilation}/{@code success}/{@code errorMessage} keeps working.
 */
public record DecompileResultDto(
    String functionName,
    String functionAddress,
    String decompilation,
    boolean success,
    String errorMessage,
    String style,
    List<Map<String, Object>> syntaxTree,
    List<Map<String, Object>> addressMap
) {
    /**
     * Create a successful decompilation result.
     */
    public static DecompileResultDto success(String functionName, String functionAddress, String decompilation) {
        return new DecompileResultDto(functionName, functionAddress, decompilation, true, null, null, null, null);
    }

    /**
     * Create a failed decompilation result.
     */
    public static DecompileResultDto failure(String functionName, String functionAddress, String errorMessage) {
        return new DecompileResultDto(functionName, functionAddress, null, false, errorMessage, null, null, null);
    }

    /**
     * Create a successful result that also carries the requested extras.
     *
     * @param style       the decompiler simplification style that produced the output
     * @param syntaxTree  the decompiler's token tree, or null when not requested
     * @param addressMap  decompiler line number -> address, or null when not requested
     */
    public static DecompileResultDto rich(String functionName, String functionAddress, String decompilation,
                                          String style, List<Map<String, Object>> syntaxTree,
                                          List<Map<String, Object>> addressMap) {
        return new DecompileResultDto(functionName, functionAddress, decompilation, true, null,
            style, syntaxTree, addressMap);
    }
}
