"""Function analysis commands."""

import os
import time
from contextlib import contextmanager

import click
from urllib.parse import quote

from ..client.exceptions import GhidraError
from ..utils import should_page, page_output, rich_echo, validate_address

DEFAULT_DECOMPILATION_TIMEOUT = 1200
try:
    # The README documents GHYDRA_DECOMP_TIMEOUT; the historical GHIDRA_DECOMP_TIMEOUT
    # spelling is still accepted so an existing shell keeps working.
    DEFAULT_DECOMPILATION_TIMEOUT = int(os.environ.get(
        "GHYDRA_DECOMP_TIMEOUT",
        os.environ.get("GHIDRA_DECOMP_TIMEOUT", "1200")))
    if DEFAULT_DECOMPILATION_TIMEOUT <= 0:
        raise ValueError
except ValueError:
    DEFAULT_DECOMPILATION_TIMEOUT = 1200


def _function_endpoint(ctx, name, address, suffix=""):
    """Resolve the --name/--address pair into an endpoint path.

    Exactly one of the two must be given; the messages are the ones the other commands
    of this group already print.

    Args:
        ctx: The click context
        name: Function name, or None
        address: Function address, or None
        suffix: Extra path appended to the function path (e.g. "/pcode")

    Returns:
        The endpoint path to request
    """
    if not name and not address:
        rich_echo("[red]Error:[/red] Either --name or --address is required", err=True)
        ctx.exit(1)
    if name and address:
        rich_echo("[red]Error:[/red] Cannot specify both --name and --address", err=True)
        ctx.exit(1)

    if address:
        base = f'functions/{validate_address(address)}'
    else:
        base = f'functions/by-name/{quote(name)}'
    return f'{base}{suffix}'


@contextmanager
def _decompiler_timeout(client, timeout):
    """Keep the HTTP timeout above the requested decompilation timeout.

    The transport timeout must not fire before the decompiler gives up, otherwise the
    client reports a transport error instead of the decompilation result.
    """
    original = client.timeout
    client.timeout = max(original, timeout + 30)
    try:
        yield
    finally:
        client.timeout = original


def _wait_for_job(client, job_id, timeout, poll_interval=1.0):
    """Poll a background decompilation until it is done or failed.

    Args:
        client: The HTTP client
        job_id: The job id
        timeout: Maximum number of seconds to wait
        poll_interval: Seconds between two polls

    Returns:
        The last job status response
    """
    deadline = time.monotonic() + timeout
    while True:
        response = client.get(f'decompile/jobs/{quote(job_id)}')
        result = response.get('result', {}) or {}
        status = str(result.get('status', ''))
        if status in ('done', 'failed'):
            return response
        if time.monotonic() >= deadline:
            return response
        time.sleep(poll_interval)


def _slice_code(response, start_line, end_line, max_lines):
    """Apply the requested line window client-side.

    The plugin returns the whole function and ignores start_line/end_line/max_lines, so
    without this the user silently got the full listing while believing they asked for a
    slice.
    """
    result = response.get("result")
    if not isinstance(result, dict):
        return response

    code = result.get("decompilation")
    if not isinstance(code, str) or not code:
        return response

    lines = code.splitlines()
    start = max(1, start_line or 1)
    end = end_line if end_line else len(lines)
    window = lines[start - 1:end]
    if max_lines:
        window = window[:max_lines]

    result["decompilation"] = "\n".join(window)
    return response


@click.group('functions')
def functions():
    """Function analysis and manipulation commands.

    Commands for listing, analyzing, and modifying functions in the binary.
    """
    pass


@functions.command('list')
@click.option('--offset', type=int, default=0, help='Pagination offset')
@click.option('--limit', type=int, default=100, help='Maximum results to return')
@click.option('--name-contains', help='Filter by function name substring (case-insensitive)')
@click.option('--name-matches', help='Filter by function name regex pattern')
@click.option('--containing-address', help='Find function containing this address (hex)')
@click.option('--addr-min', help='Only return functions at or above this address (hex)')
@click.option('--addr-max', help='Only return functions at or below this address (hex)')
@click.pass_context
def list_functions(ctx, offset, limit, name_contains, name_matches, containing_address,
                   addr_min, addr_max):
    """List all functions with optional filtering.

    \b
    Examples:
        ghydra functions list
        ghydra functions list --name-contains main
        ghydra functions list --name-matches "^sub_.*"
        ghydra functions list --containing-address 0x401234
        ghydra functions list --addr-min 0x401000 --addr-max 0x402000
        ghydra functions list --limit 50
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        params = {
            'offset': offset,
            'limit': limit
        }

        if name_contains:
            params['name_contains'] = name_contains
        if name_matches:
            params['name_matches_regex'] = name_matches
        if containing_address:
            params['containing_addr'] = validate_address(containing_address)
        if addr_min:
            params['addr_min'] = validate_address(addr_min)
        if addr_max:
            params['addr_max'] = validate_address(addr_max)

        response = client.get('functions', params=params)
        output = formatter.format_functions_list(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('search')
@click.argument('name')
@click.option('--regex', '-r', is_flag=True, help='Treat NAME as a regex pattern')
@click.option('--offset', type=int, default=0, help='Pagination offset')
@click.option('--limit', type=int, default=100, help='Maximum results to return')
@click.pass_context
def search_functions(ctx, name, regex, offset, limit):
    """Search for functions by name.

    \b
    Examples:
        ghydra functions search ClassifyStar
        ghydra functions search main
        ghydra functions search --regex "^sub_.*"
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        params = {'offset': offset, 'limit': limit}
        if regex:
            params['name_matches_regex'] = name
        else:
            params['name_contains'] = name

        response = client.get('functions', params=params)
        output = formatter.format_functions_list(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('get-containing')
@click.argument('address')
@click.pass_context
def get_containing(ctx, address):
    """Find the function containing the specified address.

    \b
    Example:
        ghydra functions get-containing 0x401234
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        params = {'containing_addr': validate_address(address)}
        response = client.get('functions', params=params)
        output = formatter.format_functions_list(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('get-next')
@click.argument('address')
@click.pass_context
def get_next(ctx, address):
    """Get the next function after the given address (by memory order).

    \b
    Example:
        ghydra functions get-next 0x401000
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        params = {'after': validate_address(address)}
        response = client.get('functions', params=params)
        output = formatter.format_functions_list(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('get-prev')
@click.argument('address')
@click.pass_context
def get_prev(ctx, address):
    """Get the previous function before the given address (by memory order).

    \b
    Example:
        ghydra functions get-prev 0x402000
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        params = {'before': validate_address(address)}
        response = client.get('functions', params=params)
        output = formatter.format_functions_list(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('get')
@click.option('--name', '-n', help='Function fully-qualified name (e.g. "FOM::Read"); a bare name matches the global namespace only')
@click.option('--address', '-a', help='Function address (hex)')
@click.pass_context
def get_function(ctx, name, address):
    """Get detailed information about a function.

    Either --name or --address must be specified.

    \b
    Examples:
        ghydra functions get --name main
        ghydra functions get --address 0x401000
    """
    if not name and not address:
        rich_echo("[red]Error:[/red] Either --name or --address is required", err=True)
        ctx.exit(1)

    if name and address:
        rich_echo("[red]Error:[/red] Cannot specify both --name and --address", err=True)
        ctx.exit(1)

    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        # Build endpoint
        if address:
            endpoint = f'functions/{validate_address(address)}'
        else:
            endpoint = f'functions/by-name/{quote(name)}'

        # Make API request
        response = client.get(endpoint)

        output = formatter.format_function_info(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('decompile')
@click.option('--name', '-n', help='Function fully-qualified name (e.g. "FOM::Read"); a bare name matches the global namespace only')
@click.option('--address', '-a', help='Function address (hex)')
@click.option('--timeout', type=int, default=DEFAULT_DECOMPILATION_TIMEOUT,
              help=f'Decompilation timeout in seconds (default: {DEFAULT_DECOMPILATION_TIMEOUT})')
@click.option('--start-line', type=int, help='Start line (1-indexed)')
@click.option('--end-line', type=int, help='End line (inclusive)')
@click.option('--max-lines', type=int, help='Maximum lines to return')
@click.option('--style', help='Decompiler simplification style (e.g. "decompile", "simplify")')
@click.option('--syntax-tree', is_flag=True, help='Also return the decompiler token tree')
@click.option('--with-addresses', is_flag=True, help='Also return the decompiler line -> address map')
@click.pass_context
def decompile(ctx, name, address, timeout, start_line, end_line, max_lines, style,
              syntax_tree, with_addresses):
    """Decompile a function to C pseudocode.

    Either --name or --address must be specified.

    \b
    Examples:
        ghydra functions decompile --name main
        ghydra functions decompile --address 0x401000
        ghydra functions decompile --name main --start-line 10 --end-line 20
        ghydra functions decompile --address 0x401000 --with-addresses --style simplify
    """
    if not name and not address:
        rich_echo("[red]Error:[/red] Either --name or --address is required", err=True)
        ctx.exit(1)

    if name and address:
        rich_echo("[red]Error:[/red] Cannot specify both --name and --address", err=True)
        ctx.exit(1)

    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        # Build endpoint
        if address:
            endpoint = f'functions/{validate_address(address)}/decompile'
        else:
            endpoint = f'functions/by-name/{quote(name)}/decompile'

        # Build query parameters. The plugin reads `timeout`, and `style`,
        # `syntax_tree` and `with_addresses` are real decompiler settings that the
        # server used to ignore. The line window is applied client-side below.
        params = {'timeout': timeout}
        if style:
            params['style'] = style
        if syntax_tree:
            params['syntax_tree'] = 'true'
        if with_addresses:
            params['with_addresses'] = 'true'

        # Keep HTTP timeout slightly above requested decompilation timeout
        # so client transport timeout does not fire first.
        original_timeout = client.timeout
        client.timeout = max(original_timeout, timeout + 30)
        try:
            response = client.get(endpoint, params=params)
        finally:
            client.timeout = original_timeout

        response = _slice_code(response, start_line, end_line, max_lines)
        output = formatter.format_decompiled_code(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('disassemble')
@click.option('--name', '-n', help='Function fully-qualified name (e.g. "FOM::Read"); a bare name matches the global namespace only')
@click.option('--address', '-a', help='Function address (hex)')
@click.option('--offset', '-o', default=0, type=int, help='Number of instructions to skip')
@click.option('--limit', '-l', default=0, type=int,
              help='Max instructions to return (0 = server default page of 100; the server caps a page at 1000)')
@click.pass_context
def disassemble(ctx, name, address, offset, limit):
    """Get disassembly for a function.

    Either --name or --address must be specified.

    \b
    Examples:
        ghydra functions disassemble --name main
        ghydra functions disassemble --address 0x401000
        ghydra functions disassemble --name main --offset 50 --limit 100
    """
    if not name and not address:
        rich_echo("[red]Error:[/red] Either --name or --address is required", err=True)
        ctx.exit(1)

    if name and address:
        rich_echo("[red]Error:[/red] Cannot specify both --name and --address", err=True)
        ctx.exit(1)

    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        if address:
            endpoint = f'functions/{validate_address(address)}/disassembly'
        else:
            endpoint = f'functions/by-name/{quote(name)}/disassembly'

        params = {}
        if offset > 0:
            params['offset'] = offset
        if limit > 0:
            params['limit'] = limit

        response = client.get(endpoint, params=params)

        output = formatter.format_disassembly(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('create')
@click.option('--address', '-a', required=True, help='Address for new function (hex)')
@click.pass_context
def create_function(ctx, address):
    """Create a new function at specified address.

    \b
    Example:
        ghydra functions create --address 0x401500
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        response = client.post('functions', json_data={'address': validate_address(address)})

        output = formatter.format_simple_result(response)
        click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('rename')
@click.option('--old-name', help='Current fully-qualified function name; a bare name matches the global namespace only')
@click.option('--address', '-a', help='Function address (hex)')
@click.option('--new-name', required=True, help='New FQN; "A::B::foo" moves into namespace A::B (created if absent); leading "::" moves to global; bare keeps the current namespace')
@click.pass_context
def rename_function(ctx, old_name, address, new_name):
    """Rename a function.

    Either --old-name or --address must be specified.

    \b
    Examples:
        ghydra functions rename --old-name sub_401000 --new-name main
        ghydra functions rename --address 0x401000 --new-name main
    """
    if not old_name and not address:
        rich_echo("[red]Error:[/red] Either --old-name or --address is required", err=True)
        ctx.exit(1)

    if old_name and address:
        rich_echo("[red]Error:[/red] Cannot specify both --old-name and --address", err=True)
        ctx.exit(1)

    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        # Build endpoint
        if address:
            endpoint = f'functions/{validate_address(address)}'
        else:
            endpoint = f'functions/by-name/{quote(old_name)}'

        # Make API request
        data = {'name': new_name}
        response = client.patch(endpoint, data=data)

        output = formatter.format_simple_result(response)
        click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('set-signature')
@click.option('--name', '-n', help='Function fully-qualified name (e.g. "FOM::Read"); a bare name matches the global namespace only')
@click.option('--address', '-a', help='Function address (hex)')
@click.option('--signature', required=True, help='Function signature (e.g., "int func(char *data, int size)")')
@click.pass_context
def set_signature(ctx, name, address, signature):
    """Set function signature/prototype.

    Either --name or --address must be specified.

    \b
    Examples:
        ghydra functions set-signature --name main --signature "int main(int argc, char **argv)"
        ghydra functions set-signature --address 0x401000 --signature "void func(void)"
    """
    if not name and not address:
        rich_echo("[red]Error:[/red] Either --name or --address is required", err=True)
        ctx.exit(1)

    if name and address:
        rich_echo("[red]Error:[/red] Cannot specify both --name and --address", err=True)
        ctx.exit(1)

    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        # Build endpoint
        if address:
            endpoint = f'functions/{validate_address(address)}'
        else:
            endpoint = f'functions/by-name/{quote(name)}'

        # Make API request
        data = {'signature': signature}
        response = client.patch(endpoint, data=data)

        output = formatter.format_simple_result(response)
        click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('delete')
@click.option('--name', '-n', help='Function fully-qualified name (e.g. "FOM::Read"); a bare name matches the global namespace only')
@click.option('--address', '-a', help='Function address (hex)')
@click.pass_context
def delete_function(ctx, name, address):
    """Delete a function."""
    if not name and not address:
        rich_echo("[red]Error:[/red] Either --name or --address is required", err=True)
        ctx.exit(1)

    if name and address:
        rich_echo("[red]Error:[/red] Cannot specify both --name and --address", err=True)
        ctx.exit(1)

    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        if address:
            endpoint = f'functions/{validate_address(address)}'
        else:
            endpoint = f'functions/by-name/{quote(name)}'

        response = client.delete(endpoint)
        output = formatter.format_simple_result(response)
        click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('get-variables')
@click.option('--name', '-n', help='Function fully-qualified name (e.g. "FOM::Read"); a bare name matches the global namespace only')
@click.option('--address', '-a', help='Function address (hex)')
@click.pass_context
def get_variables(ctx, name, address):
    """Get variables for a function.

    Either --name or --address must be specified.

    \b
    Examples:
        ghydra functions get-variables --name main
        ghydra functions get-variables --address 0x401000
    """
    if not name and not address:
        rich_echo("[red]Error:[/red] Either --name or --address is required", err=True)
        ctx.exit(1)

    if name and address:
        rich_echo("[red]Error:[/red] Cannot specify both --name and --address", err=True)
        ctx.exit(1)

    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        # Build endpoint
        if address:
            endpoint = f'functions/{validate_address(address)}/variables'
        else:
            endpoint = f'functions/by-name/{quote(name)}/variables'

        # Make API request
        response = client.get(endpoint)

        # The variables endpoint answers {function: {...}, variables: [...]}; the generic
        # function-info formatter printed "?" for every field and dropped the variables.
        output = formatter.format_function_variables(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('update-variable')
@click.option('--address', '-a', required=True, help='Function address (hex)')
@click.option('--variable-name', required=True, help='Existing variable name')
@click.option('--new-name', help='New variable name')
@click.option('--new-data-type', help='New variable data type')
@click.pass_context
def update_variable(ctx, address, variable_name, new_name, new_data_type):
    """Update a local variable in a function."""
    if not new_name and not new_data_type:
        rich_echo("[red]Error:[/red] At least one of --new-name or --new-data-type is required", err=True)
        ctx.exit(1)

    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        endpoint = f'functions/{validate_address(address)}/variables/{quote(variable_name)}'
        data = {}
        if new_name:
            data['name'] = new_name
        if new_data_type:
            data['data_type'] = new_data_type

        response = client.patch(endpoint, data=data)
        output = formatter.format_simple_result(response)
        click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        rich_echo(error_output, err=True)
        ctx.exit(1)


@functions.command('set-comment')
@click.option('--address', '-a', required=True, help='Function address (hex)')
@click.option('--comment', required=True, help='Comment text (empty string removes comment)')
@click.pass_context
def set_comment(ctx, address, comment):
    """Set a decompiler-friendly comment at a function.

    Sets the function's plate comment through PATCH /functions/{address}.

    \b
    Example:
        ghydra functions set-comment --address 0x401000 --comment "Main entry point"
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    addr = validate_address(address)

    try:
        response = client.patch(f'functions/{addr}', data={'comment': comment})
        output = formatter.format_simple_result(response)
        click.echo(output)
    except GhidraError as e:
        # No silent fallback to a pre-comment at the entry address: when the function PATCH
        # failed (wrong address, no such function) the fallback wrote a DIFFERENT comment
        # kind and reported success, discarding the real error.
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)


@functions.command('pcode')
@click.option('--name', '-n', help='Function fully-qualified name (e.g. "FOM::Read"); a bare name matches the global namespace only')
@click.option('--address', '-a', help='Function address (hex)')
@click.option('--timeout', type=int, default=DEFAULT_DECOMPILATION_TIMEOUT,
              help=f'Decompilation timeout in seconds (default: {DEFAULT_DECOMPILATION_TIMEOUT})')
@click.pass_context
def pcode(ctx, name, address, timeout):
    """Export the SSA P-code of a function.

    Either --name or --address must be specified.

    \b
    Examples:
        ghydra functions pcode --name main
        ghydra functions pcode --address 0x401000
    """
    endpoint = _function_endpoint(ctx, name, address, '/pcode')

    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        with _decompiler_timeout(client, timeout):
            response = client.get(endpoint, params={'timeout': timeout})

        output = formatter.format_pcode(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)


@functions.command('struct-suggestions')
@click.option('--address', '-a', required=True, help='Function address (hex)')
@click.option('--timeout', type=int, default=DEFAULT_DECOMPILATION_TIMEOUT,
              help=f'Decompilation timeout in seconds (default: {DEFAULT_DECOMPILATION_TIMEOUT})')
@click.pass_context
def struct_suggestions(ctx, address, timeout):
    """Suggest struct layouts for the pointers a function accesses.

    Every base pointer the function uses at constant offsets becomes one suggestion
    with the candidate fields (offset, size, access count, type hint).

    \b
    Example:
        ghydra functions struct-suggestions --address 0x401000
    """
    endpoint = f'functions/{validate_address(address)}/struct-suggestions'

    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        with _decompiler_timeout(client, timeout):
            response = client.get(endpoint, params={'timeout': timeout})

        output = formatter.format_struct_suggestions(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)


@functions.command('patch')
@click.option('--address', '-a', required=True, help='Address to patch (hex)')
@click.option('--assembly', required=True, help='Assembly text to assemble (e.g. "mov eax, 1")')
@click.option('--dry-run/--apply', 'dry_run', default=True,
              help='Assemble only and report the bytes (default), or write them into the program')
@click.pass_context
def patch(ctx, address, assembly, dry_run):
    """Assemble replacement instructions at an address.

    A dry run only assembles: it reports the bytes before and after without touching
    the program. With --apply the bytes are written in one transaction and the
    instructions are re-created.

    \b
    Examples:
        ghydra functions patch --address 0x401000 --assembly "mov eax, 1"
        ghydra functions patch --address 0x401000 --assembly "mov eax, 1" --apply
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    endpoint = f'functions/{validate_address(address)}/patch'

    try:
        response = client.post(endpoint, json_data={
            'assembly': assembly,
            'dryRun': bool(dry_run),
        })
        output = formatter.format_patch_result(response)
        click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)


@functions.command('snapshot')
@click.option('--address', '-a', required=True, help='Function address (hex)')
@click.option('--timeout', type=int, default=DEFAULT_DECOMPILATION_TIMEOUT,
              help=f'Decompilation timeout in seconds (default: {DEFAULT_DECOMPILATION_TIMEOUT})')
@click.pass_context
def snapshot(ctx, address, timeout):
    """Store the current decompilation of a function for a later diff.

    \b
    Example:
        ghydra functions snapshot --address 0x401000
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    endpoint = f'functions/{validate_address(address)}/decompile/snapshot'

    try:
        with _decompiler_timeout(client, timeout):
            response = client.post(endpoint, params={'timeout': timeout})

        output = formatter.format_snapshot(response)
        click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)


@functions.command('diff')
@click.option('--address', '-a', required=True, help='Function address (hex)')
@click.option('--context', type=int, default=3, help='Unchanged lines kept around each change')
@click.option('--timeout', type=int, default=DEFAULT_DECOMPILATION_TIMEOUT,
              help=f'Decompilation timeout in seconds (default: {DEFAULT_DECOMPILATION_TIMEOUT})')
@click.pass_context
def diff(ctx, address, context, timeout):
    """Diff the stored snapshot against the current decompilation.

    Take a snapshot first ('ghydra functions snapshot').

    \b
    Example:
        ghydra functions diff --address 0x401000
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    endpoint = f'functions/{validate_address(address)}/decompile/diff'

    try:
        with _decompiler_timeout(client, timeout):
            response = client.get(endpoint, params={'context': context, 'timeout': timeout})

        output = formatter.format_decompile_diff(response)
        click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)


@functions.command('decompile-job')
@click.option('--address', '-a', required=True, help='Function address (hex)')
@click.option('--timeout', type=int, default=DEFAULT_DECOMPILATION_TIMEOUT,
              help=f'Decompilation timeout in seconds (default: {DEFAULT_DECOMPILATION_TIMEOUT})')
@click.option('--style', help='Decompiler simplification style (e.g. "decompile", "simplify")')
@click.option('--syntax-tree', is_flag=True, help='Also return the decompiler token tree')
@click.option('--with-addresses', is_flag=True, help='Also return the decompiler line -> address map')
@click.option('--wait', 'wait', is_flag=True, help='Poll the job until it is done (or failed)')
@click.pass_context
def decompile_job(ctx, address, timeout, style, syntax_tree, with_addresses, wait):
    """Start a background decompilation and print its job id.

    The plugin answers 202 with the job id, so no request has to stay open for the
    whole (possibly very long) decompilation.

    \b
    Examples:
        ghydra functions decompile-job --address 0x401000
        ghydra functions decompile-job --address 0x401000 --wait
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    endpoint = f'functions/{validate_address(address)}/decompile/jobs'

    params = {'timeout': timeout}
    if style:
        params['style'] = style
    if syntax_tree:
        params['syntax_tree'] = 'true'
    if with_addresses:
        params['with_addresses'] = 'true'

    try:
        response = client.post(endpoint, params=params)
        result = response.get('result', {}) or {}
        job_id = str(result.get('jobId', ''))

        if not job_id:
            # The plugin answers 202 with the job id; without one there is nothing to
            # poll, so say so instead of pretending the job started.
            rich_echo("[red]Error:[/red] The plugin did not return a job id", err=True)
            ctx.exit(1)

        # The job id comes first and on its own line, so a script can pick it up.
        click.echo(job_id)

        if wait:
            with _decompiler_timeout(client, timeout):
                response = _wait_for_job(client, job_id, timeout + 60)
            result = response.get('result', {}) or {}
            if str(result.get('status')) == 'failed':
                rich_echo(formatter.format_error(
                    GhidraError(str(result.get('error', 'The decompilation failed')))), err=True)
                ctx.exit(1)

        output = formatter.format_job_status(response)
        click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)


@functions.command('job-status')
@click.option('--job-id', required=True, help='Job id returned by decompile-job')
@click.option('--wait', 'wait', is_flag=True, help='Poll until the job is done (or failed)')
@click.pass_context
def job_status(ctx, job_id, wait):
    """Show the status of a background decompilation.

    \b
    Example:
        ghydra functions job-status --job-id 8f0c1b2a
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        if wait:
            response = _wait_for_job(client, job_id, DEFAULT_DECOMPILATION_TIMEOUT + 60)
        else:
            response = client.get(f'decompile/jobs/{quote(job_id)}')

        result = response.get('result', {}) or {}
        output = formatter.format_job_status(response)
        click.echo(output)

        if str(result.get('status')) == 'failed':
            ctx.exit(1)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)


@functions.command('job-cancel')
@click.option('--job-id', required=True, help='Job id returned by decompile-job')
@click.pass_context
def job_cancel(ctx, job_id):
    """Ask a background decompilation to stop.

    \b
    Example:
        ghydra functions job-cancel --job-id 8f0c1b2a
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        response = client.post(f'decompile/jobs/{quote(job_id)}/cancel')
        output = formatter.format_simple_result(response)
        click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)
