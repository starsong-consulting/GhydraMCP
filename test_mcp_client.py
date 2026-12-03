#!/usr/bin/env python3
"""
Test script for the GhydraMCP bridge using the MCP client.

The bridge renders most tool results as plain text (its @text_output decorator
turns the HATEOAS payload into a table or a short confirmation string), so this
suite asserts on the text the bridge really returns instead of json.loads()-ing
a payload that is not JSON.

Fixtures (the function and the data item used for the mutating checks) are
discovered through the HTTP API, because the HTTP API returns the exact values
the bridge only renders as a table.

Exit codes:
  0  every check that ran passed
  1  at least one check failed
  2  nothing was verified (no Ghidra instance on the configured host/port)
"""
import logging
import os
import sys
from datetime import timedelta

import anyio
import requests
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

# Host/port of the Ghidra instance under test. "127.0.0.1" instead of
# "localhost": the name resolves to two addresses (::1 and 127.0.0.1), so every
# probe would first waste a connection attempt on the address that is down.
GHYDRAMCP_TEST_HOST = os.getenv('GHYDRAMCP_TEST_HOST') or '127.0.0.1'
GHYDRAMCP_TEST_PORT = int(os.getenv('GHYDRAMCP_TEST_PORT', '8192'))
BASE_URL = f"http://{GHYDRAMCP_TEST_HOST}:{GHYDRAMCP_TEST_PORT}"

# Timeouts for the direct HTTP calls (fixture discovery, preflight, read-back).
HTTP_TIMEOUT = 10
PROBE_TIMEOUT = 2

# Bridge-side timeouts, in seconds. Without them the bridge waits 900s for a
# normal request and 1200s for a decompilation, which turns a wedged Ghidra
# into a wedged test suite.
BRIDGE_TIMEOUT = "60"
BRIDGE_DECOMP_TIMEOUT = "120"

# Explicit decompiler timeout for the single decompile call of this suite.
DECOMPILE_TIMEOUT = 30

# Upper bound for a whole bridge session and for a single MCP round trip.
SESSION_TIMEOUT_SECONDS = 600
RPC_TIMEOUT_SECONDS = 180

BRIDGE_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "bridge_mcp_hydra.py")

# Exit codes
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_SKIPPED = 2

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("mcp_client_test")


class SkipCheck(Exception):
    """Raised by a check that has nothing to assert on."""


class CheckRunner:
    """Runs the named checks of a suite and keeps the tally."""

    def __init__(self, title):
        self.title = title
        self.passed = 0
        self.failures = []
        self.skips = []

    async def run(self, name, check, *args, **kwargs):
        """Run one check and record it as passed, failed or skipped."""
        try:
            await check(*args, **kwargs)
        except SkipCheck as e:
            logger.info(f"SKIP  {name}: {e}")
            self.skips.append((name, str(e)))
        except Exception as e:
            logger.error(f"FAIL  {name}: {e}")
            self.failures.append((name, str(e)))
        else:
            self.passed += 1
            logger.info(f"PASS  {name}")

    def report(self):
        """Print the tally and return the process exit code."""
        total = self.passed + len(self.failures) + len(self.skips)
        logger.info(f"{self.title}: {self.passed}/{total} checks passed, "
                    f"{len(self.failures)} failed, {len(self.skips)} skipped")
        for name, reason in self.failures:
            print(f"FAILED: {name}: {reason}", file=sys.stderr)
        for name, reason in self.skips:
            print(f"SKIPPED: {name}: {reason}", file=sys.stderr)

        if self.failures:
            return EXIT_FAILED
        if self.passed == 0:
            # Nothing was verified: this is a skip, never a pass.
            return EXIT_SKIPPED
        return EXIT_OK


def bridge_env():
    """Environment for the bridge process: the current environment plus our timeouts."""
    env = dict(os.environ)
    env["GHIDRA_TIMEOUT"] = BRIDGE_TIMEOUT
    env["GHIDRA_DECOMP_TIMEOUT"] = BRIDGE_DECOMP_TIMEOUT
    env["GHIDRA_HOST"] = GHYDRAMCP_TEST_HOST
    return env


def raw_text(result):
    """Return the concatenated text payload of an MCP tool result."""
    content = getattr(result, "content", None) or []
    return "\n".join(getattr(item, "text", "") for item in content).strip()


def tool_text(result, what):
    """Return the text payload of a tool result that is expected to succeed."""
    assert result is not None, f"{what}: no result returned"
    text = raw_text(result)
    assert not getattr(result, "isError", False), f"{what}: tool reported an error: {text}"
    assert text, f"{what}: tool returned empty text"
    return text


def error_text(result, what):
    """Return the text payload of a tool result that is expected to fail."""
    assert result is not None, f"{what}: no result returned"
    text = raw_text(result)
    assert getattr(result, "isError", False) or text.startswith("Error:"), \
        f"{what}: expected a failure, got: {text}"
    return text


def field_value(text, label):
    """Extract a 'Label: value' pair from the bridge's plain-text output."""
    prefix = f"{label}:"
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(prefix):
            return stripped[len(prefix):].strip()
    return None


def http_json(path, params=None):
    """GET a JSON document from the Ghidra HTTP API."""
    response = requests.get(f"{BASE_URL}{path}", params=params, timeout=HTTP_TIMEOUT)
    response.raise_for_status()
    return response.json()


def server_available():
    """True when a Ghidra instance answers on the configured host and port."""
    try:
        response = requests.get(f"{BASE_URL}/info", timeout=PROBE_TIMEOUT)
    except requests.exceptions.RequestException:
        return False
    return response.status_code == 200


def find_function():
    """Return {name, address, signature} for the first function, or None."""
    try:
        data = http_json("/functions", params={"limit": 1})
    except (requests.exceptions.RequestException, ValueError):
        return None
    items = data.get("result") or []
    if not items:
        return None
    function = items[0]
    name = function.get("name")
    address = function.get("address")
    if not name or not address:
        return None
    return {"name": name, "address": address,
            "signature": function.get("signature", "")}


def find_data_item():
    """Return {address, label, dataType} for a defined data item, or None."""
    try:
        data = http_json("/data", params={"limit": 1})
    except (requests.exceptions.RequestException, ValueError):
        return None
    items = data.get("result") or []
    if not items:
        return None
    item = items[0]
    address = item.get("address")
    if not address:
        return None
    return {"address": address,
            "label": item.get("label", ""),
            "dataType": item.get("dataType", "")}


async def run_with_cleanup(action, cleanup):
    """Run `action`, then always run `cleanup`.

    Both failures are reported: when the action failed and the cleanup failed
    too, the cleanup error is appended instead of replacing the original one.
    """
    action_error = None
    cleanup_error = None

    try:
        await action()
    except Exception as e:
        action_error = e

    try:
        await cleanup()
    except Exception as e:
        cleanup_error = e

    if action_error is not None:
        if cleanup_error is not None:
            raise AssertionError(f"{action_error} | cleanup also failed: {cleanup_error}")
        raise action_error
    if cleanup_error is not None:
        raise cleanup_error


async def check_tool_catalog(session):
    """Every tool this suite uses has to be exposed by the bridge."""
    tools = await session.list_tools()
    names = {tool.name for tool in tools.tools}
    expected = [
        "instances_discover", "instances_list", "instances_use", "instances_current",
        "functions_list", "functions_get", "functions_rename", "functions_set_signature",
        "functions_decompile", "functions_disassemble", "functions_get_variables",
        "functions_set_comment", "comments_set", "comments_get",
        "data_create", "data_rename", "data_set_type", "data_delete",
        "memory_read", "ui_get_current_address", "ui_get_current_function",
        "analysis_get_callgraph",
    ]
    missing = [name for name in expected if name not in names]
    assert not missing, f"bridge does not expose: {missing}"
    logger.info(f"Bridge exposes {len(names)} tools, all expected ones included")


async def check_instances(session):
    """Instance discovery and selection must work and report the right port."""
    discovered = tool_text(await session.call_tool("instances_discover"), "instances_discover")
    assert not discovered.startswith("Error:"), f"instances_discover failed: {discovered}"

    listed = tool_text(await session.call_tool("instances_list"), "instances_list")
    assert not listed.startswith("Error:"), f"instances_list failed: {listed}"

    used = tool_text(
        await session.call_tool("instances_use", arguments={"port": GHYDRAMCP_TEST_PORT}),
        "instances_use")
    assert not used.startswith("Error:"), f"instances_use failed: {used}"
    assert f"port {GHYDRAMCP_TEST_PORT}" in used, \
        f"instances_use reported the wrong port: {used}"

    current = tool_text(await session.call_tool("instances_current"), "instances_current")
    assert not current.startswith("Error:"), f"instances_current failed: {current}"
    assert f"Instance :{GHYDRAMCP_TEST_PORT}" in current, \
        f"instances_current reported the wrong instance: {current}"


async def check_functions_read(session, func):
    """The read-only function tools have to return usable text."""
    listed = tool_text(
        await session.call_tool("functions_list", arguments={"offset": 0, "limit": 5}),
        "functions_list")
    assert not listed.startswith("Error:"), f"functions_list failed: {listed}"
    assert listed.startswith("Functions ("), \
        f"functions_list returned unexpected text: {listed}"

    got = tool_text(
        await session.call_tool("functions_get", arguments={"address": func["address"]}),
        "functions_get")
    assert not got.startswith("Error:"), f"functions_get failed: {got}"
    assert field_value(got, "Function") == func["name"], \
        f"functions_get returned the wrong name: {got}"
    assert field_value(got, "Address") == func["address"], \
        f"functions_get returned the wrong address: {got}"

    decompiled = tool_text(
        await session.call_tool("functions_decompile",
                                arguments={"address": func["address"],
                                          "timeout": DECOMPILE_TIMEOUT}),
        "functions_decompile")
    assert not decompiled.startswith("Error:"), f"functions_decompile failed: {decompiled}"

    disassembled = tool_text(
        await session.call_tool("functions_disassemble", arguments={"address": func["address"]}),
        "functions_disassemble")
    assert not disassembled.startswith("Error:"), \
        f"functions_disassemble failed: {disassembled}"

    variables = tool_text(
        await session.call_tool("functions_get_variables", arguments={"address": func["address"]}),
        "functions_get_variables")
    assert not variables.startswith("Error:"), f"functions_get_variables failed: {variables}"
    assert variables.startswith("Variables for "), \
        f"functions_get_variables returned unexpected text: {variables}"

    callgraph = tool_text(
        await session.call_tool("analysis_get_callgraph", arguments={"address": func["address"]}),
        "analysis_get_callgraph")
    assert not callgraph.startswith("Error:"), f"analysis_get_callgraph failed: {callgraph}"

    ui_address = tool_text(await session.call_tool("ui_get_current_address"),
                            "ui_get_current_address")
    assert not ui_address.startswith("Error:"), f"ui_get_current_address failed: {ui_address}"
    assert field_value(ui_address, "address"), \
        f"ui_get_current_address returned no address: {ui_address}"


async def check_function_rename(session, func):
    """Renaming a function has to take effect and has to be reverted."""
    original = func["name"]
    renamed = f"{original}_mcp_test"

    async def action():
        result = tool_text(
            await session.call_tool("functions_rename",
                                    arguments={"old_name": original, "new_name": renamed}),
            "functions_rename")
        assert result.strip() == "Done", \
            f"functions_rename returned unexpected text: {result}"

        got = tool_text(await session.call_tool("functions_get", arguments={"name": renamed}),
                        "functions_get(renamed)")
        assert field_value(got, "Function") == renamed, \
            f"the rename did not take effect: {got}"

    async def cleanup():
        probe = await session.call_tool("functions_get", arguments={"name": renamed})
        probe_text = raw_text(probe)
        if not probe_text or probe_text.startswith("Error:"):
            # The rename never happened, there is nothing to revert.
            return
        revert = tool_text(
            await session.call_tool("functions_rename",
                                    arguments={"old_name": renamed, "new_name": original}),
            "functions_rename(revert)")
        assert revert.strip() == "Done", f"reverting the rename failed: {revert}"

        got = tool_text(await session.call_tool("functions_get", arguments={"name": original}),
                        "functions_get(original)")
        assert field_value(got, "Function") == original, \
            f"the rename was not reverted: {got}"

    await run_with_cleanup(action, cleanup)


async def check_function_signature(session, func):
    """Setting a signature has to take effect and has to be reverted."""
    got = tool_text(
        await session.call_tool("functions_get", arguments={"address": func["address"]}),
        "functions_get(signature)")
    original = field_value(got, "Signature")
    assert original, f"no signature reported for {func['name']}: {got}"

    leaf = func["name"].split("::")[-1]
    modified = f"byte {leaf}(uint * mcp_data, short mcp_count, int * mcp_key)"

    async def action():
        result = tool_text(
            await session.call_tool("functions_set_signature",
                                    arguments={"address": func["address"],
                                              "signature": modified}),
            "functions_set_signature")
        assert result.strip() == "Done", \
            f"functions_set_signature returned unexpected text: {result}"

        verify = tool_text(
            await session.call_tool("functions_get", arguments={"address": func["address"]}),
            "functions_get(signature after set)")
        assert field_value(verify, "Signature") == modified, \
            f"the signature was not applied: {verify}"

    async def cleanup():
        result = tool_text(
            await session.call_tool("functions_set_signature",
                                    arguments={"address": func["address"],
                                              "signature": original}),
            "functions_set_signature(restore)")
        assert result.strip() == "Done", f"restoring the signature failed: {result}"

        verify = tool_text(
            await session.call_tool("functions_get", arguments={"address": func["address"]}),
            "functions_get(signature after restore)")
        assert field_value(verify, "Signature") == original, \
            f"the signature was not restored: {verify}"

    await run_with_cleanup(action, cleanup)


async def check_comments(session, func):
    """A plate comment has to be stored, read back and restored."""
    address = func["address"]
    state = {}

    async def action():
        read = tool_text(
            await session.call_tool("comments_get",
                                    arguments={"address": address, "comment_type": "plate"}),
            "comments_get")
        assert not read.startswith("Error:"), f"comments_get failed: {read}"
        state["original"] = field_value(read, "comment") or ""

        comment = f"MCP PLATE COMMENT {os.getpid()}"
        result = tool_text(
            await session.call_tool("comments_set",
                                    arguments={"address": address, "comment": comment,
                                              "comment_type": "plate"}),
            "comments_set")
        assert result.strip() == "Done", f"comments_set returned unexpected text: {result}"

        read_back = tool_text(
            await session.call_tool("comments_get",
                                    arguments={"address": address, "comment_type": "plate"}),
            "comments_get(read-back)")
        assert field_value(read_back, "comment") == comment, \
            f"the comment was not stored: {field_value(read_back, 'comment')!r}"

    async def cleanup():
        result = tool_text(
            await session.call_tool("comments_set",
                                    arguments={"address": address,
                                              "comment": state.get("original", ""),
                                              "comment_type": "plate"}),
            "comments_set(restore)")
        assert result.strip() == "Done", f"restoring the comment failed: {result}"

        read_back = tool_text(
            await session.call_tool("comments_get",
                                    arguments={"address": address, "comment_type": "plate"}),
            "comments_get(restored)")
        assert field_value(read_back, "comment") == state.get("original", ""), \
            f"the comment was not restored: {read_back}"

    await run_with_cleanup(action, cleanup)


async def check_function_comment(session, func):
    """The function comment has to be stored and restored."""
    address = func["address"]
    try:
        original = http_json(f"/functions/{address}").get("result", {}).get("comment") or ""
    except (requests.exceptions.RequestException, ValueError):
        original = ""

    comment = f"MCP FUNCTION COMMENT {os.getpid()}"

    async def action():
        result = tool_text(
            await session.call_tool("functions_set_comment",
                                    arguments={"address": address, "comment": comment}),
            "functions_set_comment")
        assert result.strip() == "Done", \
            f"functions_set_comment returned unexpected text: {result}"

        stored = http_json(f"/functions/{address}").get("result", {}).get("comment")
        assert stored == comment, f"the function comment was not stored: {stored!r}"

    async def cleanup():
        result = tool_text(
            await session.call_tool("functions_set_comment",
                                    arguments={"address": address, "comment": original}),
            "functions_set_comment(restore)")
        assert result.strip() == "Done", f"restoring the function comment failed: {result}"

        stored = http_json(f"/functions/{address}").get("result", {}).get("comment") or ""
        assert stored == original, \
            f"the function comment was not restored: {stored!r} != {original!r}"

    await run_with_cleanup(action, cleanup)


async def check_data_operations(session, item):
    """The data tools have to work and every mutation has to be reverted."""
    address = item["address"]
    original_name = item["label"]
    original_type = item["dataType"]
    test_name = f"MCP_TEST_DATA_{os.getpid()}"

    async def action():
        created = tool_text(
            await session.call_tool("data_create",
                                    arguments={"address": address, "data_type": "byte"}),
            "data_create")
        assert created.strip() == "Done", f"data_create returned unexpected text: {created}"

        renamed = tool_text(
            await session.call_tool("data_rename",
                                    arguments={"address": address, "name": test_name}),
            "data_rename")
        assert renamed.strip() == "Done", f"data_rename returned unexpected text: {renamed}"

        stored = http_json(f"/data/{address}").get("result", {})
        assert stored.get("label") == test_name, \
            f"the data item was not renamed: {stored.get('label')!r}"

        retyped = tool_text(
            await session.call_tool("data_set_type",
                                    arguments={"address": address, "data_type": "byte"}),
            "data_set_type")
        assert retyped.strip() == "Done", f"data_set_type returned unexpected text: {retyped}"

        stored = http_json(f"/data/{address}").get("result", {})
        assert stored.get("dataType") == "byte", \
            f"the data item was not retyped: {stored.get('dataType')!r}"

        read = tool_text(
            await session.call_tool("memory_read",
                                    arguments={"address": address, "length": 4}),
            "memory_read")
        assert read.startswith(f"Memory at {address}"), \
            f"memory_read returned unexpected text: {read}"

    async def cleanup():
        if original_type:
            restored = tool_text(
                await session.call_tool("data_set_type",
                                        arguments={"address": address,
                                                  "data_type": original_type}),
                "data_set_type(restore)")
            assert restored.strip() == "Done", f"restoring the data type failed: {restored}"
        if original_name:
            restored = tool_text(
                await session.call_tool("data_rename",
                                        arguments={"address": address, "name": original_name}),
                "data_rename(restore)")
            assert restored.strip() == "Done", f"restoring the data name failed: {restored}"

    await run_with_cleanup(action, cleanup)


async def check_negative_cases(session):
    """Invalid input has to be rejected, not silently accepted."""
    bad_rename = error_text(
        await session.call_tool("functions_rename",
                                arguments={"old_name": "nonexistent_function_mcp",
                                          "new_name": "should_fail"}),
        "functions_rename(bad name)")
    logger.info(f"functions_rename rejected the bad name: {bad_rename}")

    bad_get = error_text(
        await session.call_tool("functions_get",
                                arguments={"name": "nonexistent_function_mcp"}),
        "functions_get(bad name)")
    logger.info(f"functions_get rejected the bad name: {bad_get}")

    bad_comment = error_text(
        await session.call_tool("comments_set",
                                arguments={"address": "0xinvalid", "comment": "should fail",
                                          "comment_type": "plate"}),
        "comments_set(bad address)")
    logger.info(f"comments_set rejected the bad address: {bad_comment}")


async def run_suite():
    """Run every check of this suite against a live Ghidra instance."""
    runner = CheckRunner("MCP bridge tests")

    server_parameters = StdioServerParameters(
        command=sys.executable,
        args=[BRIDGE_SCRIPT],
        env=bridge_env(),
        cwd=os.path.dirname(BRIDGE_SCRIPT),
    )

    logger.info("Connecting to the bridge...")
    with anyio.fail_after(SESSION_TIMEOUT_SECONDS):
        async with stdio_client(server_parameters) as (read_stream, write_stream):
            async with ClientSession(
                read_stream, write_stream,
                read_timeout_seconds=timedelta(seconds=RPC_TIMEOUT_SECONDS),
            ) as session:
                logger.info("Initializing the session...")
                await session.initialize()

                await runner.run("tool catalog", check_tool_catalog, session)
                await runner.run("instances", check_instances, session)

                func = find_function()
                if func is None:
                    logger.warning("No function available in the program")
                else:
                    logger.info(f"Using function {func['name']} at {func['address']}")
                    await runner.run("function reads", check_functions_read, session, func)
                    await runner.run("function rename", check_function_rename, session, func)
                    await runner.run("function signature", check_function_signature, session, func)
                    await runner.run("comments", check_comments, session, func)
                    await runner.run("function comment", check_function_comment, session, func)

                item = find_data_item()
                if item is None:
                    logger.warning("No defined data item available in the program")
                else:
                    logger.info(f"Using data item at {item['address']} ({item['dataType']})")
                    await runner.run("data operations", check_data_operations, session, item)

                await runner.run("negative cases", check_negative_cases, session)

    return runner


def main():
    """Main entry point."""
    if not server_available():
        print(f"SKIPPED: no Ghidra instance answering on {BASE_URL}", file=sys.stderr)
        logger.info("No Ghidra instance reachable - nothing to verify.")
        return EXIT_SKIPPED

    try:
        runner = anyio.run(run_suite)
    except Exception as e:
        logger.error(f"Error: {e}")
        print(f"FAILED: the bridge session failed: {e}", file=sys.stderr)
        return EXIT_FAILED

    return runner.report()


if __name__ == "__main__":
    sys.exit(main())
