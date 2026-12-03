package eu.starsong.ghidra.middleware;

import io.javalin.http.Context;
import io.javalin.http.Handler;
import org.jetbrains.annotations.NotNull;

/**
 * CORS middleware that adds appropriate headers for cross-origin requests.
 */
public class CorsHandler implements Handler {

    // CORS is opt-in. This API is unauthenticated and binds all interfaces by default, so a
    // wildcard origin let any web page the user visits read the whole analysis (and, once
    // preflight works, issue destructive writes). Set -Dghidra.mcp.cors.origin=https://host
    // or GHYDRA_CORS_ORIGIN to enable it for a specific origin.
    private static final String ALLOWED_ORIGIN = resolveAllowedOrigin();

    private static String resolveAllowedOrigin() {
        String origin = System.getProperty("ghidra.mcp.cors.origin");
        if (origin == null || origin.isEmpty()) {
            origin = System.getenv("GHYDRA_CORS_ORIGIN");
        }
        return (origin != null && !origin.isEmpty()) ? origin : null;
    }

    @Override
    public void handle(@NotNull Context ctx) {
        if (ALLOWED_ORIGIN == null) {
            return;
        }
        ctx.header("Access-Control-Allow-Origin", ALLOWED_ORIGIN);
        ctx.header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
        ctx.header("Access-Control-Allow-Headers", "Content-Type, X-Request-ID, Authorization");
        ctx.header("Access-Control-Max-Age", "3600");
    }
}
