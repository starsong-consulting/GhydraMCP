package eu.starsong.ghidra.middleware;

import eu.starsong.ghidra.server.GhydraServer.UnauthorizedException;
import io.javalin.http.Context;
import io.javalin.http.Handler;
import org.jetbrains.annotations.NotNull;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Optional bearer-token authentication.
 *
 * <p>Opt-in: with no token configured the handler does nothing and the API stays as open as
 * before. Set {@code -Dghidra.mcp.auth.token=<secret>} or {@code GHYDRA_AUTH_TOKEN} to
 * require {@code Authorization: Bearer <secret>} on every request. The comparison is
 * constant-time so a wrong token cannot be probed byte by byte.
 */
public class AuthHandler implements Handler {

    private static final String TOKEN = resolveToken();

    private static String resolveToken() {
        String token = System.getProperty("ghidra.mcp.auth.token");
        if (token == null || token.isEmpty()) {
            token = System.getenv("GHYDRA_AUTH_TOKEN");
        }
        return (token != null && !token.isEmpty()) ? token : null;
    }

    /** True when a token is configured, i.e. authentication is enforced. */
    public static boolean isEnabled() {
        return TOKEN != null;
    }

    @Override
    public void handle(@NotNull Context ctx) {
        if (TOKEN == null) {
            return;
        }
        // A CORS preflight is sent without credentials by design (the browser cannot attach
        // Authorization to it), so it must not be rejected here; the real request that
        // follows still has to carry the token.
        if ("OPTIONS".equalsIgnoreCase(ctx.method().name())) {
            return;
        }
        String header = ctx.header("Authorization");
        String presented = null;
        if (header != null && header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            presented = header.substring(7).trim();
        }
        if (presented == null || !MessageDigest.isEqual(
                presented.getBytes(StandardCharsets.UTF_8), TOKEN.getBytes(StandardCharsets.UTF_8))) {
            throw new UnauthorizedException("A valid bearer token is required");
        }
    }
}
