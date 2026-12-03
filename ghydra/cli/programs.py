"""Program listing commands."""

import click

from ..client.exceptions import GhidraError
from ..utils import should_page, page_output, rich_echo


@click.group('programs')
def programs():
    """Program listing commands.

    Commands for the programs of the current project: listing them and fetching one
    by its program id.
    """
    pass


@programs.command('list')
@click.option('--project', 'project_name', help='Only the programs of this project')
@click.option('--name-contains', help='Only the programs whose name contains this text')
@click.option('--offset', type=int, default=0, help='Pagination offset')
@click.option('--limit', type=int, default=100, help='Maximum results to return')
@click.pass_context
def list_programs(ctx, project_name, name_contains, offset, limit):
    """List the programs of the project.

    Every entry carries the program id that 'ghydra programs get' and
    'ghydra project delete-program' accept, plus whether the program is open.

    \b
    Examples:
        ghydra programs list
        ghydra programs list --project MyProject --name-contains malware
        ghydra programs list --limit 20
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        params = {
            'offset': offset,
            'limit': limit
        }
        if project_name:
            params['project'] = project_name
        if name_contains:
            params['name_contains'] = name_contains

        response = client.get('programs', params=params)
        output = formatter.format_programs_list(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)


@programs.command('get')
@click.option('--id', 'program_id', required=True,
              help='Program id: "current", "project:/path/file" or a file name')
@click.pass_context
def get_program(ctx, program_id):
    """Get one program by id.

    The id is sent as it is: the plugin route is a wildcard, so an id that contains a
    "/" still addresses a program that lives in a project folder.

    \b
    Examples:
        ghydra programs get --id current
        ghydra programs get --id "MyProject:/malware.exe"
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        endpoint = 'programs/current' if program_id == 'current' else f'programs/{program_id}'

        response = client.get(endpoint)
        output = formatter.format_simple_result(response)
        click.echo(output)

    except GhidraError as e:
        rich_echo(formatter.format_error(e), err=True)
        ctx.exit(1)
