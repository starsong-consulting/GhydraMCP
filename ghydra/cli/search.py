"""Unified search command."""

import click
from rich.markup import escape

from ..client.exceptions import GhidraError
from ..utils import should_page, page_output, rich_echo

#: The kinds the plugin's /search endpoint understands.
SUPPORTED_SEARCH_KINDS = ('functions', 'symbols', 'strings', 'comments', 'bytes')


@click.command('search')
@click.option('--query', '-q', required=True, help='Text to look for (a hex pattern for the bytes kind)')
@click.option('--kinds', default=','.join(SUPPORTED_SEARCH_KINDS),
              help=f'Comma-separated kinds to search (default: all of {", ".join(SUPPORTED_SEARCH_KINDS)})')
@click.option('--limit', type=int, default=100, help='Maximum hits to return')
@click.pass_context
def search(ctx, query, kinds, limit):
    """Search functions, symbols, strings, comments and bytes in one go.

    \b
    Examples:
        ghydra search --query password
        ghydra search --query "strcmp" --kinds functions,symbols
        ghydra search --query "deadbeef" --kinds bytes
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    requested = [kind.strip().lower() for kind in (kinds or '').split(',') if kind.strip()]
    if not requested:
        rich_echo(
            "[red]Error:[/red] --kinds needs at least one kind "
            f"({', '.join(SUPPORTED_SEARCH_KINDS)})",
            err=True,
        )
        ctx.exit(1)

    unknown = [kind for kind in requested if kind not in SUPPORTED_SEARCH_KINDS]
    if unknown:
        rich_echo(
            f"[red]Error:[/red] Unknown search kind(s): {escape(', '.join(unknown))}. "
            f"Valid kinds: {', '.join(SUPPORTED_SEARCH_KINDS)}",
            err=True,
        )
        ctx.exit(1)

    try:
        params = {
            'q': query,
            'kinds': ','.join(requested),
            'limit': limit
        }

        response = client.get('search', params=params)
        output = formatter.format_search_results(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)
