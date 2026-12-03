"""Current program commands: undo and redo of the analysis database."""

import click

from ..client.exceptions import GhidraError
from ..utils import rich_echo


@click.group('program')
def program():
    """Commands for the program that is currently open.

    Undo and redo revert or repeat the analysis transactions of the open program.
    """
    pass


@program.command('undo-state')
@click.pass_context
def undo_state(ctx):
    """Show what can be undone and redone.

    The stack entries are the names of the transactions the plugin wrote, which makes
    them a usable checkpoint list.

    \b
    Example:
        ghydra program undo-state
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        response = client.get('program/undo-state')
        output = formatter.format_undo_state(response)
        click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)


@program.command('undo')
@click.option('--steps', type=int, default=1, help='Number of transactions to undo (default: 1)')
@click.pass_context
def undo(ctx, steps):
    """Undo analysis transactions.

    \b
    Examples:
        ghydra program undo
        ghydra program undo --steps 3
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        response = client.post('program/undo', params={'steps': steps})
        output = formatter.format_undo_result(response)
        click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)


@program.command('redo')
@click.option('--steps', type=int, default=1, help='Number of transactions to redo (default: 1)')
@click.pass_context
def redo(ctx, steps):
    """Redo analysis transactions.

    \b
    Examples:
        ghydra program redo
        ghydra program redo --steps 3
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        response = client.post('program/redo', params={'steps': steps})
        output = formatter.format_undo_result(response)
        click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)
