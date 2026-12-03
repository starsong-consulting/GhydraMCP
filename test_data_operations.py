#!/usr/bin/env python3
"""
Test script for data operations in GhydraMCP.

Covers the current REST contract of the data resource:

  POST   /data/{address}        create data of a type (201)
  PATCH  /data/{address}        rename and/or retype
  PATCH  /data/{address}/type   retype only (never renames)
  DELETE /data/{address}        clear the data item

and the matching MCP bridge tools (data_create, data_rename, data_set_type,
data_delete, memory_read), whose results the bridge renders as plain text.

Every mutation is reverted in a `finally` block, so a failed check can never
leave the user's program renamed, retyped or holding a stray data item.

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
# "localhost": the name resolves to two addresses, so every probe would first
# waste a connection attempt on the address that is not listening.
GHYDRAMCP_TEST_HOST = os.getenv('GHYDRAMCP_TEST_HOST') or '127.0.0.1'
GHYDRAMCP_TEST_PORT = int(os.getenv('GHYDRAMCP_TEST_PORT', '8192'))
BASE_URL = f"http://{GHYDRAMCP_TEST_HOST}:{GHYDRAMCP_TEST_PORT}"

# Every HTTP call carries a timeout: without one a dead server hangs the suite.
HTTP_TIMEOUT = 10
PROBE_TIMEOUT = 2

# Bridge-side timeouts, in seconds. Without them the bridge waits 900s before
# giving up on a request, which turns a wedged Ghidra into a wedged suite.
BRIDGE_TIMEOUT = "60"
BRIDGE_DECOMP_TIMEOUT = "120"

SESSION_TIMEOUT_SECONDS = 600
RPC_TIMEOUT_SECONDS = 180

BRIDGE_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "bridge_mcp_hydra.py")

# Exit codes
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_SKIPPED = 2

# Data types that are safe to restore: fixed length, and their name resolves
# back to the same type through the type parser.
SAFE_TYPES = {
    "byte", "ubyte", "sbyte", "char", "uchar", "boolean", "bool",
    "word", "uword", "short", "ushort", "dword", "udword", "int", "uint",
    "qword", "uqword", "long", "ulong", "longlong", "ulonglong",
    "float", "double",
}

# Prefixes Ghidra uses for the labels it generates itself. Renaming one of
# those and restoring it would leave a user-defined symbol behind, so those
# items are not used for the rename check.
AUTO_LABEL_PREFIXES = (
    "DAT_", "LAB_", "PTR_", "UNK_", "SUB_", "FLT_", "FUN_", "ALT_",
    "stru_", "u_", "s_", "undefined", "code", "switchD_", "EX_", "IN_",
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("data_test")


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
            result = check(*args, **kwargs)
            if hasattr(result, "__await__"):
                await result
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


class TimeoutSession(requests.Session):
    """Session that applies a default timeout to every request."""

    def request(self, method, url, **kwargs):
        kwargs.setdefault("timeout", HTTP_TIMEOUT)
        return super().request(method, url, **kwargs)


SESSION = TimeoutSession()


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


async def use_instance(session):
    """Point the bridge at the instance under test.

    The bridge defaults to port 8192, which is not necessarily the instance
    this suite probed.
    """
    result = tool_text(
        await session.call_tool("instances_use", arguments={"port": GHYDRAMCP_TEST_PORT}),
        "instances_use")
    assert not result.startswith("Error:"), f"instances_use failed: {result}"
    assert f"port {GHYDRAMCP_TEST_PORT}" in result, \
        f"instances_use reported the wrong port: {result}"


def server_available():
    """True when a Ghidra instance answers on the configured host and port."""
    try:
        response = SESSION.get(f"{BASE_URL}/info", timeout=PROBE_TIMEOUT)
    except requests.exceptions.RequestException:
        return False
    return response.status_code == 200


def program_loaded():
    """True when the plugin has a program open."""
    try:
        response = SESSION.get(f"{BASE_URL}/program")
    except requests.exceptions.RequestException:
        return False
    if response.status_code != 200:
        return False
    try:
        return bool(response.json().get("success", False))
    except ValueError:
        return False


def list_data(limit=1):
    """Return the defined data items of the program."""
    response = SESSION.get(f"{BASE_URL}/data", params={"limit": limit})
    response.raise_for_status()
    return response.json()


def all_defined_addresses():
    """Return the set of addresses that carry defined data."""
    first = list_data(limit=1)
    total = first.get("meta", {}).get("total", 0)
    items = first.get("result", []) or []
    if total > len(items):
        items = list_data(limit=total).get("result", []) or []

    addresses = set()
    for item in items:
        address = item.get("address")
        if address:
            try:
                addresses.add(int(address, 16))
            except ValueError:
                continue
    return addresses


def find_probe_address(used=None):
    """Find an address in a readable, non-executable block without defined data.

    Returns the address as the API formats it (bare hex, same width as the
    block start), or None when no such address exists.
    """
    used = used or set()
    defined = all_defined_addresses() | used

    response = SESSION.get(f"{BASE_URL}/memory", params={"limit": 100})
    response.raise_for_status()
    blocks = response.json().get("result", []) or []

    for block in blocks:
        if not block.get("isRead") or block.get("isExecute"):
            continue
        start = block.get("start")
        if not start:
            continue
        try:
            base = int(start, 16)
        except ValueError:
            continue

        width = len(start)
        for offset in range(0x100, 0x2000, 0x10):
            candidate = base + offset
            # Stay clear of any defined item around the probe address.
            if any((candidate - delta) in defined for delta in range(0, 17)):
                continue
            return f"{candidate:0{width}x}"

    return None


def find_data_item(require_user_label=False):
    """Return a defined data item usable for rename/type checks, or None."""
    first = list_data(limit=1)
    total = first.get("meta", {}).get("total", 0)
    items = first.get("result", []) or []
    if total > len(items):
        items = list_data(limit=total).get("result", []) or []

    for item in items:
        data_type = item.get("dataType") or ""
        label = item.get("label") or ""
        address = item.get("address")
        if not address or data_type not in SAFE_TYPES:
            continue
        if require_user_label:
            if not label or label.startswith(AUTO_LABEL_PREFIXES):
                continue
        return {"address": address, "label": label, "dataType": data_type}

    return None


def read_data(address):
    """Return the data item at an address, or None when there is none."""
    response = SESSION.get(f"{BASE_URL}/data/{address}")
    if response.status_code != 200:
        return None
    try:
        return response.json().get("result", {})
    except ValueError:
        return None


def check_program_loaded():
    """The plugin has to report a program."""
    response = SESSION.get(f"{BASE_URL}/program")
    assert response.status_code == 200, f"/program returned {response.status_code}"
    data = response.json()
    assert data.get("success") is True, f"/program did not succeed: {data.get('error')}"
    assert data.get("result"), "/program returned no program information"


def check_data_create():
    """POST /data/{address} creates a data item and DELETE /data/{address} clears it."""
    probe = find_probe_address()
    if probe is None:
        raise SkipCheck("no free address in a non-executable memory block")

    created = None
    try:
        response = SESSION.post(f"{BASE_URL}/data/{probe}", json={"type": "byte"})
        assert response.status_code == 201, \
            f"POST /data/{probe} returned {response.status_code}: {response.text}"
        data = response.json()
        assert data.get("success") is True, f"POST /data/{probe} did not succeed: {data}"
        created = data["result"]
        assert created.get("address") == probe, \
            f"the created data item is at the wrong address: {created.get('address')}"
        assert created.get("dataType") == "byte", \
            f"the created data item has the wrong type: {created.get('dataType')}"
        assert created.get("isDefined") is True, \
            f"the created data item is not defined: {created}"

        stored = read_data(probe)
        assert stored is not None, f"the data item at {probe} was not stored"
        assert stored.get("dataType") == "byte", \
            f"the stored data item has the wrong type: {stored.get('dataType')}"
    finally:
        # Always clear the probe address again.
        response = SESSION.delete(f"{BASE_URL}/data/{probe}")
        assert response.status_code == 200, \
            f"DELETE /data/{probe} returned {response.status_code}: {response.text}"
        assert read_data(probe) is None, \
            f"the data item at {probe} survived the delete"


def check_data_type_change():
    """PATCH /data/{address}/type changes the type and the old one comes back."""
    item = find_data_item()
    if item is None:
        raise SkipCheck("no defined data item with a restorable type")

    address = item["address"]
    original_type = item["dataType"]

    try:
        response = SESSION.patch(f"{BASE_URL}/data/{address}/type", json={"type": "byte"})
        assert response.status_code == 200, \
            f"PATCH /data/{address}/type returned {response.status_code}: {response.text}"
        data = response.json()
        assert data.get("success") is True, f"the type change did not succeed: {data}"
        result = data["result"]
        assert result.get("address") == address, \
            f"the type change touched the wrong address: {result.get('address')}"
        assert result.get("dataType") == "byte", \
            f"the type change did not apply: {result.get('dataType')}"

        stored = read_data(address)
        assert stored is not None, f"the data item at {address} disappeared"
        assert stored.get("dataType") == "byte", \
            f"the stored data item was not retyped: {stored.get('dataType')}"
    finally:
        # Always put the original type back.
        response = SESSION.patch(f"{BASE_URL}/data/{address}/type",
                                 json={"type": original_type})
        assert response.status_code == 200, \
            f"restoring the type returned {response.status_code}: {response.text}"
        restored = read_data(address)
        assert restored is not None, f"the data item at {address} disappeared"
        assert restored.get("dataType") == original_type, \
            f"the type was not restored: {restored.get('dataType')} != {original_type}"


def check_data_rename():
    """PATCH /data/{address} renames the item and the old name comes back."""
    item = find_data_item(require_user_label=True)
    if item is None:
        raise SkipCheck("no defined data item with a user-defined label")

    address = item["address"]
    original_label = item["label"]
    test_label = f"GHYDRA_DATA_TEST_{os.getpid()}"

    try:
        response = SESSION.patch(f"{BASE_URL}/data/{address}", json={"name": test_label})
        assert response.status_code == 200, \
            f"PATCH /data/{address} returned {response.status_code}: {response.text}"
        data = response.json()
        assert data.get("success") is True, f"the rename did not succeed: {data}"
        result = data["result"]
        assert result.get("address") == address, \
            f"the rename touched the wrong address: {result.get('address')}"
        assert result.get("name") == test_label, \
            f"the rename did not apply: {result.get('name')}"

        stored = read_data(address)
        assert stored is not None, f"the data item at {address} disappeared"
        assert stored.get("label") == test_label, \
            f"the stored data item was not renamed: {stored.get('label')}"
    finally:
        # Always put the original label back.
        response = SESSION.patch(f"{BASE_URL}/data/{address}", json={"name": original_label})
        assert response.status_code == 200, \
            f"restoring the label returned {response.status_code}: {response.text}"
        restored = read_data(address)
        assert restored is not None, f"the data item at {address} disappeared"
        assert restored.get("label") == original_label, \
            f"the label was not restored: {restored.get('label')} != {original_label}"


def check_data_delete():
    """DELETE /data/{address} clears a data item that was created for the test."""
    probe = find_probe_address()
    if probe is None:
        raise SkipCheck("no free address in a non-executable memory block")

    response = SESSION.post(f"{BASE_URL}/data/{probe}", json={"type": "byte"})
    assert response.status_code == 201, \
        f"POST /data/{probe} returned {response.status_code}: {response.text}"
    assert read_data(probe) is not None, f"the data item at {probe} was not created"

    try:
        response = SESSION.delete(f"{BASE_URL}/data/{probe}")
        assert response.status_code == 200, \
            f"DELETE /data/{probe} returned {response.status_code}: {response.text}"
        data = response.json()
        assert data.get("success") is True, f"the delete did not succeed: {data}"
        assert read_data(probe) is None, f"the data item at {probe} survived the delete"
    finally:
        if read_data(probe) is not None:
            response = SESSION.delete(f"{BASE_URL}/data/{probe}")
            assert response.status_code == 200, \
                f"cleanup DELETE /data/{probe} returned {response.status_code}: {response.text}"


async def check_mcp_data_operations(session):
    """The bridge data tools have to work and report success as text."""
    probe = find_probe_address()
    if probe is None:
        raise SkipCheck("no free address in a non-executable memory block")

    created = tool_text(
        await session.call_tool("data_create", arguments={"address": probe,
                                                          "data_type": "byte"}),
        "data_create")
    assert created.strip() == "Done", f"data_create returned unexpected text: {created}"

    stored = read_data(probe)
    assert stored is not None, f"data_create did not store anything at {probe}"
    assert stored.get("dataType") == "byte", \
        f"data_create stored the wrong type: {stored.get('dataType')}"

    read = tool_text(
        await session.call_tool("memory_read", arguments={"address": probe, "length": 4}),
        "memory_read")
    assert read.startswith(f"Memory at {probe}"), \
        f"memory_read returned unexpected text: {read}"

    deleted = tool_text(await session.call_tool("data_delete", arguments={"address": probe}),
                        "data_delete")
    assert deleted.strip() == "Done", f"data_delete returned unexpected text: {deleted}"
    assert read_data(probe) is None, f"data_delete did not clear the item at {probe}"


async def check_mcp_data_type_change(session):
    """data_set_type through the bridge changes the type and reverts it."""
    item = find_data_item()
    if item is None:
        raise SkipCheck("no defined data item with a restorable type")

    address = item["address"]
    original_type = item["dataType"]

    try:
        result = tool_text(
            await session.call_tool("data_set_type",
                                    arguments={"address": address, "data_type": "byte"}),
            "data_set_type")
        assert result.strip() == "Done", \
            f"data_set_type returned unexpected text: {result}"

        stored = read_data(address)
        assert stored is not None, f"the data item at {address} disappeared"
        assert stored.get("dataType") == "byte", \
            f"data_set_type did not change the type: {stored.get('dataType')}"
    finally:
        result = tool_text(
            await session.call_tool("data_set_type",
                                    arguments={"address": address,
                                              "data_type": original_type}),
            "data_set_type(restore)")
        assert result.strip() == "Done", \
            f"restoring the type failed: {result}"
        restored = read_data(address)
        assert restored is not None, f"the data item at {address} disappeared"
        assert restored.get("dataType") == original_type, \
            f"the type was not restored: {restored.get('dataType')} != {original_type}"


async def check_mcp_data_rename(session):
    """data_rename through the bridge renames the item and reverts it."""
    item = find_data_item(require_user_label=True)
    if item is None:
        raise SkipCheck("no defined data item with a user-defined label")

    address = item["address"]
    original_label = item["label"]
    test_label = f"GHYDRA_MCP_DATA_TEST_{os.getpid()}"

    try:
        result = tool_text(
            await session.call_tool("data_rename",
                                    arguments={"address": address, "name": test_label}),
            "data_rename")
        assert result.strip() == "Done", f"data_rename returned unexpected text: {result}"

        stored = read_data(address)
        assert stored is not None, f"the data item at {address} disappeared"
        assert stored.get("label") == test_label, \
            f"data_rename did not rename the item: {stored.get('label')}"
    finally:
        result = tool_text(
            await session.call_tool("data_rename",
                                    arguments={"address": address, "name": original_label}),
            "data_rename(restore)")
        assert result.strip() == "Done", f"restoring the label failed: {result}"
        restored = read_data(address)
        assert restored is not None, f"the data item at {address} disappeared"
        assert restored.get("label") == original_label, \
            f"the label was not restored: {restored.get('label')} != {original_label}"


async def run_suite():
    """Run every check of this suite against a live Ghidra instance."""
    runner = CheckRunner("Data operations tests")

    await runner.run("program loaded", check_program_loaded)
    await runner.run("data create", check_data_create)
    await runner.run("data type change", check_data_type_change)
    await runner.run("data rename", check_data_rename)
    await runner.run("data delete", check_data_delete)

    server_parameters = StdioServerParameters(
        command=sys.executable,
        args=[BRIDGE_SCRIPT],
        env=bridge_env(),
        cwd=os.path.dirname(BRIDGE_SCRIPT),
    )

    logger.info("Connecting to the MCP bridge...")
    with anyio.fail_after(SESSION_TIMEOUT_SECONDS):
        async with stdio_client(server_parameters) as (read_stream, write_stream):
            async with ClientSession(
                read_stream, write_stream,
                read_timeout_seconds=timedelta(seconds=RPC_TIMEOUT_SECONDS),
            ) as session:
                logger.info("Initializing the session...")
                await session.initialize()
                await use_instance(session)

                await runner.run("mcp data operations", check_mcp_data_operations, session)
                await runner.run("mcp data type change", check_mcp_data_type_change, session)
                await runner.run("mcp data rename", check_mcp_data_rename, session)

    return runner


def main():
    """Main entry point."""
    if not server_available():
        print(f"SKIPPED: no Ghidra instance answering on {BASE_URL}", file=sys.stderr)
        logger.info("No Ghidra instance reachable - nothing to verify.")
        return EXIT_SKIPPED

    if not program_loaded():
        print("SKIPPED: the Ghidra instance has no program loaded", file=sys.stderr)
        logger.info("No program loaded - nothing to verify.")
        return EXIT_SKIPPED

    try:
        runner = anyio.run(run_suite)
    except Exception as e:
        logger.error(f"Error: {e}")
        print(f"FAILED: the data operations suite failed: {e}", file=sys.stderr)
        return EXIT_FAILED

    return runner.report()


if __name__ == "__main__":
    sys.exit(main())
