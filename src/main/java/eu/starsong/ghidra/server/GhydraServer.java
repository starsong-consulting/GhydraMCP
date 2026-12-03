package eu.starsong.ghidra.server;

import eu.starsong.ghidra.api.ApiConstants;
import eu.starsong.ghidra.hateoas.Response;
import eu.starsong.ghidra.middleware.AuthHandler;
import eu.starsong.ghidra.middleware.CorsHandler;
import eu.starsong.ghidra.middleware.ErrorHandler;
import ghidra.framework.plugintool.PluginTool;
import ghidra.util.Msg;
import io.javalin.Javalin;
import io.javalin.http.HttpStatus;

import java.io.IOException;
import java.net.ServerSocket;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/**
 * Factory and manager for the Javalin HTTP server.
 * Handles server creation, configuration, and lifecycle.
 */
public class GhydraServer {

    private final PluginTool tool;
    private final int port;
    private final Map<Integer, Object> activeInstances;
    private final boolean isBaseInstance;
    private final List<Resource> resources = new ArrayList<>();

    private Javalin app;

    public GhydraServer(PluginTool tool, int port, Map<Integer, Object> activeInstances, boolean isBaseInstance) {
        this.tool = tool;
        this.port = port;
        this.activeInstances = activeInstances;
        this.isBaseInstance = isBaseInstance;
    }

    /**
     * Register a resource with the server.
     */
    public GhydraServer register(Resource resource) {
        resources.add(resource);
        return this;
    }

    /**
     * Register multiple resources with the server.
     */
    public GhydraServer register(Resource... resources) {
        for (Resource r : resources) {
            this.resources.add(r);
        }
        return this;
    }

    /**
     * Start the server.
     */
    public void start() {
        app = Javalin.create(config -> {
            config.showJavalinBanner = false;

            config.router.contextPath = "/";

            config.jsonMapper(new GsonMapper());
        });

        configureMiddleware();

        registerResources();

        // Bind interface is configurable. Default keeps the historical all-interfaces
        // behaviour so cross-host setups (e.g. bridge in WSL -> Ghidra on Windows) keep
        // working; set -Dghidra.mcp.bind.host=127.0.0.1 (or GHYDRA_BIND_HOST) to lock down.
        String bindHost = System.getProperty("ghidra.mcp.bind.host");
        if (bindHost == null || bindHost.isEmpty()) {
            bindHost = System.getenv("GHYDRA_BIND_HOST");
        }
        if (bindHost != null && !bindHost.isEmpty()) {
            app.start(bindHost, port);
            Msg.info(this, "GhydraMCP HTTP server started on " + bindHost + ":" + port);
        } else {
            app.start(port);
            Msg.info(this, "GhydraMCP HTTP server started on port " + port);
        }
    }

    /**
     * Stop the server.
     */
    public void stop() {
        if (app != null) {
            app.stop();
            Msg.info(this, "GhydraMCP HTTP server stopped on port " + port);
        }
    }

    /**
     * Get the Javalin app instance.
     */
    public Javalin app() {
        return app;
    }

    /**
     * Get the server port.
     */
    public int port() {
        return port;
    }

    /**
     * Check if this is the base instance.
     */
    public boolean isBaseInstance() {
        return isBaseInstance;
    }

    // -------------------------------------------------------------------------
    // Private methods
    // -------------------------------------------------------------------------

    private void configureMiddleware() {
        // Authentication runs first, so an unauthenticated request never reaches a handler
        // (and never gets CORS headers). It is a no-op unless a token is configured.
        app.before(new AuthHandler());
        app.before(new CorsHandler());

        // Answer CORS preflight explicitly: without an OPTIONS route Javalin answers 404,
        // and a browser only treats a 2xx preflight as success, so every cross-origin
        // POST/PATCH/DELETE (and any GET carrying X-Request-ID) was blocked before it was
        // ever sent. The before-handler above has already set the Allow-* headers.
        app.options("/*", ctx -> ctx.status(HttpStatus.NO_CONTENT));

        app.exception(GhidraContext.NoProgramException.class, (e, ctx) -> {
            ctx.status(HttpStatus.SERVICE_UNAVAILABLE);
            ctx.json(Response.error(ctx, port, "NO_PROGRAM_LOADED", e.getMessage()).build());
        });

        app.exception(eu.starsong.ghidra.service.ProjectService.NoProjectException.class, (e, ctx) -> {
            ctx.status(HttpStatus.SERVICE_UNAVAILABLE);
            ctx.json(Response.error(ctx, port, "NO_PROJECT_OPEN", e.getMessage()).build());
        });

        app.exception(NotFoundException.class, (e, ctx) -> {
            ctx.status(HttpStatus.NOT_FOUND);
            ctx.json(Response.error(ctx, port, e.errorCode(), e.getMessage()).build());
        });

        app.exception(UnauthorizedException.class, (e, ctx) -> {
            ctx.status(HttpStatus.UNAUTHORIZED);
            ctx.json(Response.error(ctx, port, "UNAUTHORIZED", e.getMessage()).build());
        });

        app.exception(BadRequestException.class, (e, ctx) -> {
            ctx.status(HttpStatus.BAD_REQUEST);
            ctx.json(Response.error(ctx, port, e.errorCode(), e.getMessage()).build());
        });

        // The request is well formed but the current program state refuses it
        // (for example deleting a data type that is still referenced).
        app.exception(ConflictException.class, (e, ctx) -> {
            ctx.status(HttpStatus.CONFLICT);
            ctx.json(Response.error(ctx, port, e.errorCode(), e.getMessage()).build());
        });

        // Validation failures conventionally surface as IllegalArgumentException
        // (bad address, malformed param, etc.); treat them as 400, not 500.
        app.exception(IllegalArgumentException.class, (e, ctx) -> {
            ctx.status(HttpStatus.BAD_REQUEST);
            ctx.json(Response.error(ctx, port, "BAD_REQUEST", e.getMessage()).build());
        });

        // Malformed request bodies (bodyAsClass) throw from Gson; that's client error, not 500.
        app.exception(com.google.gson.JsonSyntaxException.class, (e, ctx) -> {
            ctx.status(HttpStatus.BAD_REQUEST);
            ctx.json(Response.error(ctx, port, "INVALID_JSON", "Malformed JSON body: " + e.getMessage()).build());
        });

        app.exception(Exception.class, new ErrorHandler(port));
    }

    private void registerResources() {
        for (Resource resource : resources) {
            resource.register(app, this::createContext);
        }
    }

    /**
     * Create a GhidraContext from a Javalin Context.
     * This is passed to resources for creating handlers.
     */
    private GhidraContext createContext(io.javalin.http.Context ctx) {
        return new GhidraContext(ctx, tool, port, activeInstances);
    }

    // -------------------------------------------------------------------------
    // Static utility methods
    // -------------------------------------------------------------------------

    /**
     * Find an available port starting from the default port.
     */
    public static int findAvailablePort(Map<Integer, ?> activeInstances) {
        int basePort = ApiConstants.DEFAULT_PORT;
        int maxAttempts = ApiConstants.MAX_PORT_ATTEMPTS;

        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            int candidate = basePort + attempt;
            if (!activeInstances.containsKey(candidate)) {
                try (ServerSocket s = new ServerSocket(candidate)) {
                    return candidate;
                } catch (IOException e) {
                    // Port not available, try next
                }
            }
        }

        throw new RuntimeException("Could not find available port after " + maxAttempts + " attempts");
    }

    // -------------------------------------------------------------------------
    // Exception classes
    // -------------------------------------------------------------------------

    public static class NotFoundException extends RuntimeException {
        private final String errorCode;

        public NotFoundException(String message) {
            this(message, "NOT_FOUND");
        }

        public NotFoundException(String message, String errorCode) {
            super(message);
            this.errorCode = errorCode;
        }

        public String errorCode() {
            return errorCode;
        }
    }

    public static class BadRequestException extends RuntimeException {
        private final String errorCode;

        public BadRequestException(String message) {
            this(message, "BAD_REQUEST");
        }

        public BadRequestException(String message, String errorCode) {
            super(message);
            this.errorCode = errorCode;
        }

        public String errorCode() {
            return errorCode;
        }
    }

    public static class ConflictException extends RuntimeException {
        private final String errorCode;

        public ConflictException(String message) {
            this(message, "CONFLICT");
        }

        public ConflictException(String message, String errorCode) {
            super(message);
            this.errorCode = errorCode;
        }

        public String errorCode() {
            return errorCode;
        }
    }

    /** Thrown by the optional token auth when the bearer token is missing or wrong. */
    public static class UnauthorizedException extends RuntimeException {
        public UnauthorizedException(String message) {
            super(message);
        }
    }
}
