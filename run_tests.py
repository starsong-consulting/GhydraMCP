#!/usr/bin/env python3
"""
Test runner for GhydraMCP tests.

Runs every suite (HTTP API, MCP bridge, data operations, comments and the
Javalin port edge cases) and prints a per-suite summary.

A suite that verified nothing (Ghidra not running, nothing to assert) is
reported as SKIPPED - never as PASSED. The overall exit code mirrors that:

  0  every suite ran at least one assertion and none failed
  1  at least one suite failed
  2  no suite verified anything (everything was skipped)
"""
import importlib
import os
import subprocess
import sys
import time
import unittest

import requests

# Exit code used by the script-style suites to report "nothing was verified".
EXIT_SKIPPED = 2

PASSED = "PASSED"
FAILED = "FAILED"
SKIPPED = "SKIPPED"

# Wall-clock limit for the script-style suites so a hung bridge cannot hang the run.
SUITE_TIMEOUT_SECONDS = 900

# Host and port of the Ghidra instance under test.
TEST_HOST = os.getenv('GHYDRAMCP_TEST_HOST') or '127.0.0.1'
TEST_PORT = int(os.getenv('GHYDRAMCP_TEST_PORT', '8192'))
TEST_URL = f"http://{TEST_HOST}:{TEST_PORT}"

# Reserved name (RFC 2606) that never resolves: used to make the probes of a
# suite fail instantly instead of waiting for a connect timeout.
UNRESOLVABLE_HOST = "ghydra-mcp-not-running.invalid"

REPO_DIR = os.path.dirname(os.path.abspath(__file__))
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)


def server_reachable():
    """True when a Ghidra instance answers on /info."""
    try:
        response = requests.get(f"{TEST_URL}/info", timeout=2)
    except requests.exceptions.RequestException:
        return False
    return response.status_code == 200


def print_header(text):
    """Print a header with the given text"""
    print("\n" + "=" * 80)
    print(f" {text} ".center(80, "="))
    print("=" * 80 + "\n")


def _describe_unittest_result(result):
    """Summarise a unittest result as a (status, detail) pair.

    unittest reports a fully skipped suite as successful, so the skip count has
    to be inspected explicitly: a suite that verified nothing is SKIPPED.
    """
    total = result.testsRun
    skipped = len(result.skipped)
    failed = len(result.failures) + len(result.errors)
    passed = total - skipped - failed
    detail = f"{passed} passed, {skipped} skipped, {failed} failed"

    if total == 0:
        return SKIPPED, "no tests collected"
    if failed:
        return FAILED, detail
    if passed == 0:
        return SKIPPED, detail
    return PASSED, detail


def run_unittest_suite(module_name, title):
    """Run a unittest module in-process so skips can be told from passes."""
    print_header(title)

    try:
        module = importlib.import_module(module_name)
    except Exception as e:
        print(f"Error: could not import {module_name}: {e}")
        return FAILED, "import error"

    suite = unittest.TestLoader().loadTestsFromModule(module)
    if suite.countTestCases() == 0:
        print(f"Error: {module_name} contains no tests")
        return FAILED, "no tests collected"

    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return _describe_unittest_result(result)


def run_port_tests():
    """Run the Javalin-port edge-case tests.

    The port suite probes the plugin in setUp for every one of its tests. When
    no plugin is reachable, each probe waits for the whole connect timeout, so
    the suite is pointed at a name that cannot resolve: every test then skips
    with the very same "Ghidra not running" reason, just without the wait.
    """
    print_header("Running Javalin Port Edge-Case Tests")

    previous = os.environ.get("GHYDRAMCP_TEST_HOST")
    unreachable = not server_reachable()
    if unreachable:
        os.environ["GHYDRAMCP_TEST_HOST"] = UNRESOLVABLE_HOST
        print(f"No Ghidra instance on {TEST_URL}: the port suite is pointed at "
              f"{UNRESOLVABLE_HOST} so its probes fail instantly. Every test in it "
              f"skips, exactly as it would against the real host.")

    try:
        # Re-import so the module picks up the host it was configured with.
        sys.modules.pop("test_javalin_port", None)
        try:
            module = importlib.import_module("test_javalin_port")
        except Exception as e:
            print(f"Error: could not import test_javalin_port: {e}")
            return FAILED, "import error"

        suite = unittest.TestLoader().loadTestsFromModule(module)
        if suite.countTestCases() == 0:
            print("Error: test_javalin_port contains no tests")
            return FAILED, "no tests collected"

        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return _describe_unittest_result(result)
    finally:
        if previous is None:
            os.environ.pop("GHYDRAMCP_TEST_HOST", None)
        else:
            os.environ["GHYDRAMCP_TEST_HOST"] = previous


def run_script_suite(script, title):
    """Run a script-style suite in a subprocess and map its exit code to a status."""
    print_header(title)

    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"

    try:
        result = subprocess.run(
            [sys.executable, os.path.join(REPO_DIR, script)],
            capture_output=True,
            text=True,
            timeout=SUITE_TIMEOUT_SECONDS,
            cwd=REPO_DIR,
            env=env,
        )
    except subprocess.TimeoutExpired:
        print(f"Error: {script} exceeded {SUITE_TIMEOUT_SECONDS}s and was killed")
        return FAILED, "timeout"
    except Exception as e:
        print(f"Error running {script}: {e}")
        return FAILED, "runner error"

    if result.stdout:
        print("STDOUT:")
        print(result.stdout)

    if result.stderr:
        print("STDERR:")
        print(result.stderr)

    if result.returncode == 0:
        return PASSED, "all checks passed"
    if result.returncode == EXIT_SKIPPED:
        return SKIPPED, "nothing verified"
    return FAILED, f"exit code {result.returncode}"


def run_http_api_tests():
    """Run the HTTP API tests"""
    return run_unittest_suite("test_http_api", "Running HTTP API Tests")


def run_mcp_bridge_tests():
    """Run the MCP bridge tests"""
    return run_script_suite("test_mcp_client.py", "Running MCP Bridge Tests")


def run_data_tests():
    """Run the data operations tests."""
    return run_script_suite("test_data_operations.py", "Running Data Operations Tests")


def run_comment_tests():
    """Run the comment functionality tests."""
    return run_script_suite("test_comments.py", "Running Comment Tests")


def print_summary(suites):
    """Print the per-suite summary and return the overall status."""
    print_header("Test Summary")

    for name, (status, detail) in suites.items():
        print(f"{name}: {status} ({detail})")

    statuses = {status for status, _ in suites.values()}
    if FAILED in statuses:
        overall = FAILED
    elif PASSED in statuses:
        overall = PASSED
    else:
        overall = SKIPPED

    skipped_count = sum(1 for status, _ in suites.values() if status == SKIPPED)
    suffix = f" ({skipped_count} suite(s) verified nothing)" if skipped_count else ""
    print(f"Overall: {overall}{suffix}")
    return overall


def run_all_tests():
    """Run every suite and print the summary. Returns the overall status."""
    print_header("GhydraMCP Test Suite")

    suites = {
        "HTTP API Tests": run_http_api_tests(),
        "MCP Bridge Tests": run_mcp_bridge_tests(),
        "Data Operations Tests": run_data_tests(),
        "Comment Tests": run_comment_tests(),
        "Javalin Port Edge-Case Tests": run_port_tests(),
    }

    return print_summary(suites)


def exit_code_for(status):
    """Map an overall status to the process exit code."""
    if status == PASSED:
        return 0
    if status == SKIPPED:
        return EXIT_SKIPPED
    return 1


if __name__ == "__main__":
    # Check if we have the required dependencies
    try:
        import requests
    except ImportError:
        print("Error: The 'requests' package is required to run the tests.")
        print("Please install it with 'pip install requests'")
        sys.exit(1)

    started = time.time()

    # Parse command line arguments
    if len(sys.argv) > 1:
        if sys.argv[1] == "--http":
            status = run_http_api_tests()[0]
        elif sys.argv[1] == "--mcp":
            status = run_mcp_bridge_tests()[0]
        elif sys.argv[1] == "--data":
            status = run_data_tests()[0]
        elif sys.argv[1] == "--comments":
            status = run_comment_tests()[0]
        elif sys.argv[1] == "--port":
            status = run_port_tests()[0]
        else:
            print(f"Unknown argument: {sys.argv[1]}")
            print("Usage: python run_tests.py [--http|--mcp|--data|--comments|--port]")
            sys.exit(1)
    else:
        # Run all tests
        status = run_all_tests()

    elapsed = time.time() - started
    print(f"Elapsed: {elapsed:.1f}s")

    # Exit with the appropriate status code
    sys.exit(exit_code_for(status))
