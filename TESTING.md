# Testing GhydraMCP

This document describes how to test the GhydraMCP plugin and bridge.

## Prerequisites

- Python 3.11 or higher
- Ghidra with the GhydraMCP plugin installed and running
- The `requests` Python package (`pip install requests`)
- The `mcp` and `anyio` packages for the bridge suites (`pip install mcp anyio`)

## Running All Tests

The easiest way to run all tests is to use the test runner script:

```bash
python run_tests.py
```

This runs the HTTP API tests, the MCP bridge tests, the data operations tests,
the comment tests and the Javalin port edge-case tests, and prints a summary.

You can also run specific test suites:

```bash
# Run only the HTTP API tests
python run_tests.py --http

# Run only the MCP bridge tests
python run_tests.py --mcp

# Run only the data operations tests
python run_tests.py --data

# Run only the comment tests
python run_tests.py --comments

# Run only the Javalin port edge-case tests
python run_tests.py --port
```

### Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | Every suite ran at least one assertion and none failed |
| 1 | At least one suite failed |
| 2 | No suite verified anything - everything was skipped |

A suite that skipped every check is reported as `SKIPPED` in the summary, not
as `PASSED`: a run that verified nothing is never a pass. The same convention
applies to the standalone suites, which exit with `2` when they cannot reach a
Ghidra instance.

## HTTP API Tests

The `test_http_api.py` script tests the HTTP API exposed by the Java plugin. It verifies that the endpoints return the expected JSON structure and that the response format is consistent.

### Running the HTTP API Tests

1. Make sure Ghidra is running with the GhydraMCP plugin loaded
2. Run the tests:

```bash
python test_http_api.py
```

The HTTP API tests and the Javalin port tests skip themselves when Ghidra is
not running or when the plugin is not responding. The MCP bridge, data
operations and comment suites do the same, but they report it through their
exit code (`2`) instead of through unittest skips.

The host and the port can be overridden with the `GHYDRAMCP_TEST_HOST` and
`GHYDRAMCP_TEST_PORT` environment variables. The default host is `127.0.0.1`
and the default port is `8192`.

### What's Being Tested

- Basic connectivity to the plugin
- Response format and structure
- JSON structure consistency
- Required fields in responses
- Error handling
- Data operations (rename, retype) with the original name and type restored
  in a `finally` block, so a failed check cannot leave the program dirty

## MCP Bridge Tests

The `test_mcp_client.py` script tests the MCP bridge functionality using the MCP client library. It verifies that the bridge responds correctly to MCP requests and that the response format is consistent.

### Running the MCP Bridge Tests

1. Make sure Ghidra is running with the GhydraMCP plugin loaded
2. Run the tests:

```bash
python test_mcp_client.py
```

The test script will:
1. Check that a Ghidra instance answers on the configured host and port
2. Start the bridge and initialize the session
3. Check that every tool the suite uses is exposed by the bridge
4. Call the `instances_discover` tool
5. Call the `instances_list` tool
6. Call the `instances_use` and `instances_current` tools
7. Call the `functions_list` tool
8. Exercise the mutating tools (`functions_rename`, `functions_set_signature`,
   `comments_set`, `functions_set_comment`, `data_create`, `data_rename`,
   `data_set_type`, `data_delete`), always reverting the change afterwards

### The bridge answers with text, not JSON

Most bridge tools are wrapped in the `@text_output` decorator, which renders the
HATEOAS payload as plain text: a table for the list endpoints, `Done` for a
successful mutation and `Error: <message>` for a failure. `instances_current`,
`functions_get`, `comments_get` and `memory_read` return their fields as
`Label: value` lines. The tests assert on that text - do not `json.loads()` a
bridge tool result.

### Timeouts

The bridge is started with `GHIDRA_TIMEOUT=60` and `GHIDRA_DECOMP_TIMEOUT=120`
in its environment (merged with the current environment). Without those, a
single request would block for 900 seconds and a decompilation for 1200
seconds. The decompile call in the test suite asks for an explicit timeout of
its own.

### What's Being Tested

- MCP protocol communication
- Tool availability and structure
- Response format and structure
- Required fields in responses
- Proper initialization of the MCP session
- Ability to call tools and receive responses
- Mutating operations (tested by changing and reverting):
  - Function renaming
  - Function signature changes
  - Comment addition/removal
  - Data item creation, renaming, retyping and deletion

## Data Operations Tests

The `test_data_operations.py` script exercises the data resource through both
the HTTP API and the MCP bridge:

- `POST /data/{address}` creates a data item
- `PATCH /data/{address}` renames a data item
- `PATCH /data/{address}/type` changes the type of a data item
- `DELETE /data/{address}` clears a data item

```bash
python test_data_operations.py
```

Every mutation is reverted in a `finally` block.

## Comment Tests

The `test_comments.py` script checks the comment endpoints through both the
HTTP API and the MCP bridge:

- `POST /memory/{address}/comments/{type}` sets a comment
- `GET /memory/{address}/comments/{type}` reads it back

```bash
python test_comments.py
```

All five comment kinds (`plate`, `pre`, `post`, `eol`, `repeatable`) are
checked, and every comment is restored to its original value afterwards.

## Troubleshooting

### HTTP API Tests

- If tests are skipped with "Ghidra server not running or not accessible", make sure Ghidra is running and the GhydraMCP plugin is loaded.
- If tests fail with connection errors, check that the plugin is listening on the expected port (default: 8192).

### MCP Bridge Tests

- If the script exits with `2` and prints "no Ghidra instance answering on ...",
  the bridge was never started: no instance was reachable.
- If tests fail with JSON parsing errors, check that the bridge is responding
  with valid JSON.

## Adding New Tests

### HTTP API Tests

To add a new test for an HTTP endpoint:

1. Add a new test method to the `GhydraMCPHttpApiTests` class
2. Use the `SESSION` object (it applies the default timeout to every request)
   to make HTTP requests to the endpoint
3. Verify the response using assertions

Example:

```python
def test_new_endpoint(self):
    """Test the /new_endpoint endpoint"""
    response = SESSION.get(f"{BASE_URL}/new_endpoint")
    self.assertEqual(response.status_code, 200)
    
    # Verify response is valid JSON
    data = response.json()
    
    # Check required fields in the standard response format
    self.assertIn("success", data)
    self.assertTrue(data["success"])
    self.assertIn("timestamp", data)
    self.assertIn("port", data)
```

### MCP Bridge Tests

The bridge suites are plain scripts, not unittest classes. To add a check:

1. Write an `async def check_<something>(session, ...)` function that asserts
   on the text the bridge returns
2. Register it with `await runner.run("<name>", check_<something>, session)`
   in `run_suite()`
3. Revert every mutation in a `finally` block - use the `run_with_cleanup()`
   helper so a failed check still restores the program

Example:

```python
async def check_new_tool(session):
    """The new_tool tool reports what it did."""
    result = tool_text(await session.call_tool("new_tool", arguments={"address": "08000200"}),
                       "new_tool")
    assert result.strip() == "Done", f"new_tool returned unexpected text: {result}"
```
