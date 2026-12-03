"""Health check command: probe the configured Ghidra instance."""

import click

from ..client.exceptions import GhidraAPIError, GhidraConnectionError

#: Default range of ports scanned by --all.
DEFAULT_START_PORT = 8192
DEFAULT_END_PORT = 8201

#: A probe must never hang for the whole request timeout.
PROBE_TIMEOUT = 10


def _is_unauthorized(error: GhidraAPIError) -> bool:
    """Tell whether an API error is the plugin's "token required" answer."""
    code = str(getattr(error, 'code', '') or '').upper()
    return code == 'UNAUTHORIZED' or code == 'HTTP_401'


def _bridge_info():
    """Version and required API version of the MCP bridge shipped in this repository.

    The bridge is optional for the CLI, so a missing or broken import is reported instead of
    failing the health check.
    """
    try:
        import bridge_mcp_hydra

        return {
            'available': True,
            'version': getattr(bridge_mcp_hydra, 'BRIDGE_VERSION', '?'),
            'requiredApiVersion': getattr(bridge_mcp_hydra, 'REQUIRED_API_VERSION', None),
        }
    except Exception as exc:  # the bridge is optional; never fail the doctor on it
        return {
            'available': False,
            'version': '?',
            'requiredApiVersion': None,
            'error': str(exc),
        }


def _probe_instance(host, port, http_timeout, decompile_timeout, required=True):
    """Probe one Ghidra instance and describe its health.

    Args:
        host: Hostname or IP of the instance
        port: Port of the instance
        http_timeout: Effective HTTP timeout of the CLI
        decompile_timeout: Effective decompilation timeout of the CLI
        required: True when the instance has to answer; a scan skips the ports that
            hold no plugin instead of failing on them

    Returns:
        A report dictionary
    """
    from ..client import GhidraHTTPClient

    timeout = min(http_timeout, PROBE_TIMEOUT)
    report = {
        'target': f'{host}:{port}',
        'pluginVersion': '?',
        'apiVersion': '?',
        'programLoaded': False,
        'programName': None,
        'programId': None,
        'authRequired': False,
        'authConfigured': False,
        'authSummary': 'unknown',
        'httpTimeout': http_timeout,
        'decompileTimeout': decompile_timeout,
        'status': 'failed',
        'errors': [],
    }

    # The client resolves the bearer token from GHYDRA_AUTH_TOKEN or the config file;
    # the anonymous client deliberately sends none.
    client = GhidraHTTPClient(host=host, port=port, timeout=timeout)
    token = client.auth_token
    report['authConfigured'] = bool(token)
    anonymous = GhidraHTTPClient(host=host, port=port, timeout=timeout, auth_token='')

    try:
        version = client.get('plugin-version')
    except GhidraConnectionError as e:
        if not required:
            report['status'] = 'skipped'
            return report
        report['errors'].append(f'Cannot reach the plugin: {e}')
        report['authSummary'] = 'unknown'
        return report
    except GhidraAPIError as e:
        if _is_unauthorized(e):
            report['authRequired'] = True
            report['authSummary'] = ('required, token sent but refused' if token
                                     else 'required, NO TOKEN CONFIGURED')
            report['errors'].append(
                'The plugin requires a bearer token and the request was refused: '
                'set GHYDRA_AUTH_TOKEN or the "auth_token" key in ~/.ghydra/config.json')
        else:
            report['authSummary'] = 'unknown'
            report['errors'].append(f'{e.code}: {e.message}')
        return report

    version_info = version.get('result', {}) or {}
    report['pluginVersion'] = version_info.get('plugin_version', '?')
    report['apiVersion'] = version_info.get('api_version', '?')

    # Ask the plugin whether it wants a token at all.
    try:
        anonymous.get('plugin-version')
        report['authRequired'] = False
        report['authSummary'] = 'not required'
    except GhidraAPIError as e:
        if _is_unauthorized(e):
            report['authRequired'] = True
            report['authSummary'] = ('required, token sent' if token
                                     else 'required, NO TOKEN CONFIGURED')
            if not token:
                report['errors'].append(
                    'The plugin requires a bearer token: set GHYDRA_AUTH_TOKEN or the '
                    '"auth_token" key in ~/.ghydra/config.json')
        else:
            report['authSummary'] = 'unknown'
    except GhidraConnectionError:
        report['authSummary'] = 'unknown'

    try:
        program = client.get('program')
        program_info = program.get('result', {}) or {}
        report['programLoaded'] = True
        report['programName'] = program_info.get('name')
        report['programId'] = program_info.get('programId')
    except GhidraAPIError as e:
        if str(getattr(e, 'code', '') or '').upper() == 'NO_PROGRAM_LOADED':
            report['errors'].append('No program is loaded in Ghidra')
        else:
            report['errors'].append(f'{e.code}: {e.message}')
    except GhidraConnectionError as e:
        report['errors'].append(f'Cannot reach the plugin: {e}')

    if not report['errors']:
        report['status'] = 'ok'
    elif any('No program is loaded' in error for error in report['errors']):
        # The plugin answers, it just has nothing loaded: degraded, not broken.
        report['status'] = 'degraded'
    else:
        report['status'] = 'failed'

    return report


@click.command('doctor')
@click.option('--all', 'scan_all', is_flag=True,
              help='Probe every discovered port, not only the configured one')
@click.option('--start-port', type=int, default=DEFAULT_START_PORT, help='First port of the scan range')
@click.option('--end-port', type=int, default=DEFAULT_END_PORT, help='Last port of the scan range')
@click.option('--select', is_flag=True,
              help='Persist the recommended instance (the one with a program loaded) as the default port')
@click.pass_context
def doctor(ctx, scan_all, start_port, end_port, select):
    """Check the health of the Ghidra plugin.

    Reports the plugin version, the API version, whether a program is loaded, whether
    the plugin requires a bearer token, the effective timeouts, the MCP bridge version and
    whether the plugin API is new enough for it, and a verdict. It also names the instance
    that has a program loaded, which is the one worth talking to.

    The exit status is 1 when the instance is unreachable or broken; a reachable
    instance without a program is reported as degraded and still exits 0.

    \b
    Examples:
        ghydra doctor
        ghydra doctor --all
        ghydra doctor --all --select
    """
    from ..cli.functions import DEFAULT_DECOMPILATION_TIMEOUT

    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    host = client.host
    decompile_timeout = DEFAULT_DECOMPILATION_TIMEOUT
    http_timeout = config.timeout

    if scan_all:
        targets = [(host, port) for port in range(start_port, end_port + 1)]
    else:
        targets = [(host, client.port)]

    reports = []
    for target_host, target_port in targets:
        report = _probe_instance(target_host, target_port, http_timeout, decompile_timeout,
                                 required=not scan_all)
        if report['status'] == 'skipped':
            # A port without a plugin is not a failure of a scan.
            continue
        reports.append(report)

    bridge = _bridge_info()
    required_api = bridge.get('requiredApiVersion')
    if isinstance(required_api, int):
        for report in reports:
            api = report.get('apiVersion')
            if isinstance(api, int) and api < required_api:
                report['errors'].append(
                    f'Plugin API {api} is older than the MCP bridge requires ({required_api})')
                report['status'] = 'failed'

    statuses = {report['status'] for report in reports}
    if not reports:
        verdict = 'failed'
    elif 'failed' in statuses:
        verdict = 'failed'
    elif 'degraded' in statuses:
        verdict = 'degraded'
    else:
        verdict = 'ok'

    # The instance that actually has a program loaded is the one worth using.
    loaded = [report for report in reports if report.get('programLoaded')]
    recommended = loaded[0]['target'] if loaded else None
    recommended_port = None
    if recommended and ':' in recommended:
        try:
            recommended_port = int(recommended.rsplit(':', 1)[1])
        except ValueError:
            recommended_port = None

    selected_port = None
    if select and recommended_port is not None:
        from ..config import ConfigManager

        config.default_port = recommended_port
        ConfigManager.save(config, verbose=bool(ctx.obj.get('verbose')))
        selected_port = recommended_port

    payload = {
        'success': verdict != 'failed',
        'result': {
            'verdict': verdict,
            'httpTimeout': http_timeout,
            'decompileTimeout': decompile_timeout,
            'bridgeVersion': bridge.get('version'),
            'bridgeRequiredApiVersion': required_api,
            'bridgeAvailable': bridge.get('available'),
            'recommendedTarget': recommended,
            'selectedPort': selected_port,
            'targets': reports,
        },
    }

    output = formatter.format_doctor(payload)
    click.echo(output)

    if verdict == 'failed':
        ctx.exit(1)
