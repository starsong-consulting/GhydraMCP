package eu.starsong.ghidra.resource;

import eu.starsong.ghidra.hateoas.Response;
import eu.starsong.ghidra.server.GhidraContext;
import eu.starsong.ghidra.server.Resource;
import eu.starsong.ghidra.service.SearchService;
import io.javalin.Javalin;
import io.javalin.http.Context;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * REST resource for /search: one query across functions, symbols, strings, comments and bytes.
 */
public class SearchResource implements Resource {

    private final SearchService service;

    public SearchResource() {
        this.service = new SearchService();
    }

    public SearchResource(SearchService service) {
        this.service = service;
    }

    @Override
    public void register(Javalin app, Function<Context, GhidraContext> contextFactory) {
        app.get("/search", ctx -> search(contextFactory.apply(ctx)));
    }

    private void search(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String query = ctx.queryParam("q");
        if (query == null || query.isEmpty()) {
            throw new IllegalArgumentException("q is required");
        }

        Set<String> kinds = new LinkedHashSet<>(SearchService.supportedKinds());
        // Accept both a comma-separated value and repeated ?kinds= parameters, so a client
        // that sends a list (requests encodes it as repeated params) is not silently
        // reduced to its first entry.
        List<String> rawKinds = new ArrayList<>();
        String single = ctx.queryParam("kinds");
        if (single != null && !single.isEmpty()) {
            rawKinds.add(single);
        }
        List<String> repeated = ctx.ctx().queryParams("kinds");
        if (repeated != null) {
            rawKinds.addAll(repeated);
        }
        if (!rawKinds.isEmpty()) {
            kinds = new LinkedHashSet<>();
            for (String raw : rawKinds) {
                for (String kind : raw.split(",")) {
                    String trimmed = kind.trim().toLowerCase();
                    if (trimmed.isEmpty()) {
                        continue;
                    }
                    if (!SearchService.supportedKinds().contains(trimmed)) {
                        throw new IllegalArgumentException("Unknown search kind: " + trimmed);
                    }
                    kinds.add(trimmed);
                }
            }
        }

        int limit = ctx.queryParamAsInt("limit", 100);
        if (limit < 1) {
            limit = 1;
        }

        List<SearchService.Hit> hits = new ArrayList<>(service.search(program, query, kinds, limit));
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), Map.of(
                "query", query,
                "kinds", kinds,
                "count", hits.size(),
                "counts", SearchService.countByKind(hits),
                "hits", hits))
            .self("/search?q={}", query)
            .link("program", "/program")
            .build());
    }
}
