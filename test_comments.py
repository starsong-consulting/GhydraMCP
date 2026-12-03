#!/usr/bin/env python3
"""
Test script for the comment functionality in GhydraMCP.

Both interfaces are checked against the current contract:

  HTTP    POST /memory/{address}/comments/{type}  sets a comment
          GET  /memory/{address}/comments/{type}  reads it back

  bridge comments_set / comments_get            the same, through MCP

Every comment that is set is restored to its original value in a `finally`
block, so a failed check can never leave a comment behind in the program.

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

# The comment kinds the API accepts.
COMMENT_TYPES = ("plate", "pre", "post", "eol", "repeatable")

# Exit codes
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_SKIPPED = 2

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("comment_test")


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


def field_value(text, label):
    """Extract a 'Label: value' pair from the bridge's plain-text output."""
    prefix = f"{label}:"
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(prefix):
            return stripped[len(prefix):].strip()
    return None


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


def find_address():
    """Return an address of the loaded program, or None."""
    for path in ("/functions", "/data"):
        try:
            response = SESSION.get(f"{BASE_URL}{path}", params={"limit": 1})
        except requests.exceptions.RequestException:
            continue
        if response.status_code != 200:
            continue
        try:
            items = response.json().get("result", []) or []
        except ValueError:
            continue
        for item in items:
            address = item.get("address")
            if address:
                return address
    return None


def read_comment(address, comment_type):
    """Return the comment stored at an address, or None when there is none."""
    response = SESSION.get(f"{BASE_URL}/memory/{address}/comments/{comment_type}")
    if response.status_code != 200:
        return None
    try:
        return response.json().get("result", {}).get("comment", "")
    except ValueError:
        return None


def check_http_comments(address):
    """Every comment kind has to be stored, read back and restored."""
    for comment_type in COMMENT_TYPES:
        original = read_comment(address, comment_type)
        if original is None:
            raise SkipCheck(f"the API does not return the {comment_type} comment")

        comment = f"GHYDRA TEST {comment_type.upper()} COMMENT {os.getpid()}"
        try:
            response = SESSION.post(f"{BASE_URL}/memory/{address}/comments/{comment_type}",
                                    json={"comment": comment})
            assert response.status_code == 200, \
                f"POST {comment_type} returned {response.status_code}: {response.text}"
            data = response.json()
            assert data.get("success") is True, f"POST {comment_type} did not succeed: {data}"
            result = data.get("result", {})
            assert result.get("address") == address, \
                f"POST {comment_type} touched the wrong address: {result.get('address')}"
            assert result.get("comment_type") == comment_type, \
                f"POST {comment_type} reported the wrong type: {result.get('comment_type')}"
            assert result.get("comment") == comment, \
                f"POST {comment_type} echoed the wrong comment: {result.get('comment')}"

            stored = read_comment(address, comment_type)
            assert stored == comment, \
                f"the {comment_type} comment was not stored: {stored!r}"
        finally:
            # Always put the original comment back.
            response = SESSION.post(f"{BASE_URL}/memory/{address}/comments/{comment_type}",
                                    json={"comment": original})
            assert response.status_code == 200, \
                f"restoring the {comment_type} comment returned {response.status_code}: {response.text}"
            restored = read_comment(address, comment_type)
            assert restored == original, \
                f"the {comment_type} comment was not restored: {restored!r} != {original!r}"


async def check_bridge_comments(session, address):
    """The bridge comment tools have to store and read back the same text."""
    for comment_type in COMMENT_TYPES:
        read = tool_text(
            await session.call_tool("comments_get",
                                    arguments={"address": address,
                                              "comment_type": comment_type}),
            f"comments_get({comment_type})")
        assert not read.startswith("Error:"), f"comments_get failed: {read}"
        original = field_value(read, "comment") or ""

        comment = f"GHYDRA MCP TEST {comment_type.upper()} COMMENT {os.getpid()}"
        try:
            result = tool_text(
                await session.call_tool("comments_set",
                                        arguments={"address": address, "comment": comment,
                                                  "comment_type": comment_type}),
                f"comments_set({comment_type})")
            assert result.strip() == "Done", \
                f"comments_set returned unexpected text: {result}"

            read_back = tool_text(
                await session.call_tool("comments_get",
                                        arguments={"address": address,
                                                  "comment_type": comment_type}),
                f"comments_get({comment_type}, read-back)")
            assert field_value(read_back, "comment") == comment, \
                f"the {comment_type} comment was not stored: " \
                f"{field_value(read_back, 'comment')!r}"
        finally:
            # Always put the original comment back.
            result = tool_text(
                await session.call_tool("comments_set",
                                        arguments={"address": address, "comment": original,
                                                  "comment_type": comment_type}),
                f"comments_set({comment_type}, restore)")
            assert result.strip() == "Done", \
                f"restoring the {comment_type} comment failed: {result}"

            read_back = tool_text(
                await session.call_tool("comments_get",
                                        arguments={"address": address,
                                                  "comment_type": comment_type}),
                f"comments_get({comment_type}, restored)")
            assert field_value(read_back, "comment") == original, \
                f"the {comment_type} comment was not restored: {read_back}"


async def check_bridge_function_comment(session, address):
    """functions_set_comment has to store a function comment and restore it."""
    try:
        response = SESSION.get(f"{BASE_URL}/functions/{address}")
        original = ""
        if response.status_code == 200:
            original = response.json().get("result", {}).get("comment") or ""
    except (requests.exceptions.RequestException, ValueError):
        original = ""

    comment = f"GHYDRA MCP FUNCTION COMMENT {os.getpid()}"
    try:
        result = tool_text(
            await session.call_tool("functions_set_comment",
                                    arguments={"address": address, "comment": comment}),
            "functions_set_comment")
        assert result.strip() == "Done", \
            f"functions_set_comment returned unexpected text: {result}"

        response = SESSION.get(f"{BASE_URL}/functions/{address}")
        assert response.status_code == 200, \
            f"GET /functions/{address} returned {response.status_code}"
        stored = response.json().get("result", {}).get("comment")
        assert stored == comment, f"the function comment was not stored: {stored!r}"
    finally:
        result = tool_text(
            await session.call_tool("functions_set_comment",
                                    arguments={"address": address, "comment": original}),
            "functions_set_comment(restore)")
        assert result.strip() == "Done", f"restoring the function comment failed: {result}"

        response = SESSION.get(f"{BASE_URL}/functions/{address}")
        stored = ""
        if response.status_code == 200:
            stored = response.json().get("result", {}).get("comment") or ""
        assert stored == original, \
            f"the function comment was not restored: {stored!r} != {original!r}"


async def run_suite(address):
    """Run every check of this suite against a live Ghidra instance."""
    runner = CheckRunner("Comment tests")

    await runner.run("http comments", check_http_comments, address)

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

                await runner.run("bridge comments", check_bridge_comments, session, address)
                await runner.run("bridge function comment", check_bridge_function_comment,
                                session, address)

    return runner


def main():
    """Main entry point."""
    if not server_available():
        print(f"SKIPPED: no Ghidra instance answering on {BASE_URL}", file=sys.stderr)
        logger.info("No Ghidra instance reachable - nothing to verify.")
        return EXIT_SKIPPED

    address = find_address()
    if address is None:
        print("SKIPPED: the loaded program has no address to comment on",
              file=sys.stderr)
        logger.info("No program loaded - nothing to verify.")
        return EXIT_SKIPPED

    logger.info(f"Using address {address} for the comment tests")

    try:
        runner = anyio.run(run_suite, address)
    except Exception as e:
        logger.error(f"Error: {e}")
        print(f"FAILED: the comment suite failed: {e}", file=sys.stderr)
        return EXIT_FAILED

    return runner.report()


if __name__ == "__main__":
    sys.exit(main())
