package eu.starsong.ghidra.hateoas;

import eu.starsong.ghidra.server.GhidraContext.Pagination;

import java.util.Collections;
import java.util.List;
import java.util.function.Function;

/**
 * Utility class for paginating collections and generating HATEOAS pagination links.
 */
public class Paginator {

    private Paginator() {
    }

    /**
     * Paginate a list of items and return a paginated result.
     *
     * @param items      The full list of items
     * @param pagination The pagination parameters
     * @param basePath   The base path for generating links
     * @param <T>        The type of items
     * @return A paginated result with items and metadata
     */
    public static <T> PaginatedResult<T> paginate(List<T> items, Pagination pagination, String basePath) {
        return paginate(items, pagination.offset(), pagination.limit(), basePath);
    }

    /**
     * Paginate a list of items and return a paginated result.
     *
     * @param items    The full list of items
     * @param offset   The starting offset
     * @param limit    The maximum number of items
     * @param basePath The base path for generating links
     * @param <T>      The type of items
     * @return A paginated result with items and metadata
     */
    public static <T> PaginatedResult<T> paginate(List<T> items, int offset, int limit, String basePath) {
        if (items == null || items.isEmpty()) {
            return new PaginatedResult<>(Collections.emptyList(), 0, offset, limit, basePath);
        }

        int total = items.size();
        int start = Math.max(0, Math.min(offset, total));
        int end = Math.min(total, start + limit);

        List<T> pageItems = start < end ? items.subList(start, end) : Collections.emptyList();

        return new PaginatedResult<>(pageItems, total, offset, limit, basePath);
    }

    /**
     * Paginate a list and transform items to a different type.
     *
     * @param items      The full list of items
     * @param pagination The pagination parameters
     * @param basePath   The base path for generating links
     * @param mapper     Function to transform each item
     * @param <T>        The source item type
     * @param <R>        The target item type
     * @return A paginated result with transformed items
     */
    public static <T, R> PaginatedResult<R> paginateAndMap(
            List<T> items,
            Pagination pagination,
            String basePath,
            Function<T, R> mapper) {

        PaginatedResult<T> paginated = paginate(items, pagination, basePath);
        List<R> mapped = paginated.items().stream().map(mapper).toList();

        return new PaginatedResult<>(mapped, paginated.total(), pagination.offset(), pagination.limit(), basePath);
    }

    /**
     * Paginate a page of items when the real total is known.
     *
     * <p>Unlike {@link #paginate(List, Pagination, String)}, the total is NOT inferred from
     * the size of {@code items}: callers pass a page-sized slice (plus, optionally, one
     * probe item) together with the real match count, so the self/next/prev links describe
     * the whole collection instead of the collected budget.
     *
     * @param items      items covering at least the requested page
     * @param total      real number of matches (may be a capped lower bound)
     * @param pagination the pagination parameters
     * @param basePath   the base path for generating links
     */
    public static <T> PaginatedResult<T> paginateWithTotal(
            List<T> items, int total, Pagination pagination, String basePath) {
        return paginateWithTotal(items, total, pagination.offset(), pagination.limit(), basePath);
    }

    /**
     * Same as {@link #paginateWithTotal(List, int, Pagination, String)} with explicit
     * offset/limit, for callers (and tests) that do not hold a Pagination record.
     */
    public static <T> PaginatedResult<T> paginateWithTotal(
            List<T> items, int total, int offset, int limit, String basePath) {
        int from = Math.max(0, Math.min(offset, items.size()));
        int to = Math.min(items.size(), from + limit);
        List<T> page = from < to ? items.subList(from, to) : Collections.emptyList();
        return new PaginatedResult<>(page, Math.max(total, from + page.size()), offset, limit, basePath);
    }

    /**
     * Apply additional query parameters to pagination links.
     *
     * @param basePath    The base path
     * @param queryParams Additional query parameters (without leading &)
     * @return The base path with query parameters
     */
    public static String withQueryParams(String basePath, String queryParams) {
        if (queryParams == null || queryParams.isEmpty()) {
            return basePath;
        }
        return basePath + (basePath.contains("?") ? "&" : "?") + queryParams;
    }

    /**
     * Append the filters a collection was queried with, so the self/next/prev links do not
     * silently drop them and hand the client an unfiltered page.
     *
     * <p>Accepts key/value pairs; null or empty values are skipped and values are
     * URL-encoded. Example: {@code withFilters("/structs", "category", "/net")} yields
     * {@code /structs?category=%2Fnet}.
     */
    public static String withFilters(String basePath, String... keyValues) {
        StringBuilder query = new StringBuilder();
        for (int i = 0; i + 1 < keyValues.length; i += 2) {
            String key = keyValues[i];
            String value = keyValues[i + 1];
            if (key == null || value == null || value.isEmpty()) {
                continue;
            }
            if (query.length() > 0) {
                query.append('&');
            }
            query.append(key).append('=')
                .append(java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8));
        }
        return withQueryParams(basePath, query.toString());
    }
}
