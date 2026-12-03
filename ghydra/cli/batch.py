"""Batch command: many analysis edits in one transaction."""

import json

import click
from rich.markup import escape

from ..client.exceptions import GhidraError
from ..utils import rich_echo

#: The operations the plugin's /batch endpoint understands.
BATCH_OPERATIONS = (
    'rename_function',
    'set_function_comment',
    'set_function_signature',
    'create_function',
    'delete_function',
    'rename_data',
    'set_data_type',
    'rename_symbol',
    'delete_symbol',
    'create_struct',
    'add_struct_field',
    'delete_struct',
    'set_comment',
    'write_memory',
)


@click.command('batch')
@click.option('--file', 'ops_file', required=True,
              type=click.Path(exists=True, dir_okay=False, readable=True),
              help='JSON file with the operations to apply')
@click.option('--keep-going', is_flag=True,
              help='Keep going after a failing operation instead of rolling the whole batch back')
@click.pass_context
def batch(ctx, ops_file, keep_going):
    """Apply many analysis edits in one transaction.

    The file holds either a list of operations or an object with an "operations" list
    and an optional "stopOnError" flag:

        {"operations": [{"op": "rename_function", "address": "0x401000",
                         "new_name": "foo"}], "stopOnError": true}

    With stopOnError (the default) the first failure rolls the whole batch back.

    \b
    Examples:
        ghydra batch --file ops.json
        ghydra batch --file ops.json --keep-going
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        with open(ops_file, 'r', encoding='utf-8') as handle:
            payload = json.load(handle)
    except (OSError, ValueError) as e:
        rich_echo(f"[red]Error:[/red] Cannot read {ops_file}: {e}", err=True)
        ctx.exit(1)

    if isinstance(payload, list):
        operations = payload
        stop_on_error = not keep_going
    elif isinstance(payload, dict):
        operations = payload.get('operations')
        stop_on_error = not keep_going
        if not keep_going and isinstance(payload.get('stopOnError'), bool):
            stop_on_error = payload['stopOnError']
    else:
        operations = None
        stop_on_error = not keep_going

    if not isinstance(operations, list) or not operations:
        rich_echo('[red]Error:[/red] The batch file must hold a non-empty "operations" list', err=True)
        ctx.exit(1)

    for index, operation in enumerate(operations):
        if not isinstance(operation, dict) or not operation.get('op'):
            rich_echo(f'[red]Error:[/red] Operation {index} has no "op" field', err=True)
            ctx.exit(1)
        if operation['op'] not in BATCH_OPERATIONS:
            rich_echo(
                f'[red]Error:[/red] Unknown operation "{escape(str(operation["op"]))}" '
                f'(operation {index}). Valid operations: {", ".join(BATCH_OPERATIONS)}',
                err=True,
            )
            ctx.exit(1)

    try:
        response = client.post('batch', json_data={
            'operations': operations,
            'stopOnError': bool(stop_on_error),
        })
        output = formatter.format_batch_result(response)
        click.echo(output)

        result = response.get('result', {}) or {}
        if result.get('rolledBack') or result.get('failed'):
            # A batch that failed is not a success: say so with the exit status.
            ctx.exit(1)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)
