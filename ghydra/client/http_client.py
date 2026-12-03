"""HTTP client for Ghidra HATEOAS API."""

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .exceptions import GhidraAPIError, GhidraConnectionError

#: Environment variable that carries the plugin's bearer token.
AUTH_TOKEN_ENV = "GHYDRA_AUTH_TOKEN"

#: Key of the bearer token inside ~/.ghydra/config.json.
AUTH_TOKEN_CONFIG_KEY = "auth_token"


def read_config_file_token() -> Optional[str]:
    """Read the bearer token from ~/.ghydra/config.json.

    The config file is read directly instead of through ConfigManager: the client is
    the lower layer and must not depend on the config package (which imports the
    client for its exception types).

    Returns:
        The configured token, or None when there is no config file or no token in it
    """
    config_file = Path.home() / ".ghydra" / "config.json"
    try:
        with open(config_file, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None

    if not isinstance(data, dict):
        return None
    token = data.get(AUTH_TOKEN_CONFIG_KEY)
    if isinstance(token, str) and token.strip():
        return token.strip()
    return None


def resolve_auth_token(explicit: Optional[str] = None) -> Optional[str]:
    """Resolve the bearer token used for every request.

    An explicit token wins over everything else; the empty string means "send no token
    at all". Without an explicit token the GHYDRA_AUTH_TOKEN environment variable is
    used, and only then the token in ~/.ghydra/config.json.

    Args:
        explicit: Token handed over by the caller, or None to resolve it

    Returns:
        The token to send, or None when the plugin needs no authentication
    """
    if explicit is not None:
        return explicit.strip() or None
    env_token = os.environ.get(AUTH_TOKEN_ENV)
    if env_token and env_token.strip():
        return env_token.strip()
    return read_config_file_token()


class GhidraHTTPClient:
    """HTTP client for communicating with Ghidra plugin API.

    This client handles all HTTP communication with the Ghidra HATEOAS REST API,
    including connection pooling, retries, and error handling.

    Attributes:
        host: Hostname or IP address of Ghidra instance
        port: Port number of Ghidra instance
        timeout: Request timeout in seconds
        base_url: Full base URL for API requests
        auth_token: Bearer token sent with every request, or None when the plugin
            does not require authentication
    """

    def __init__(
        self,
        host: str = "localhost",
        port: int = 8192,
        timeout: int = 900,
        auth_token: Optional[str] = None
    ):
        """Initialize HTTP client.

        Args:
            host: Hostname or IP address (default: localhost)
            port: Port number (default: 8192)
            timeout: Request timeout in seconds (default: 900)
            auth_token: Bearer token for an authenticated plugin. None resolves it
                from GHYDRA_AUTH_TOKEN or ~/.ghydra/config.json; the empty string
                sends no token at all.
        """
        self.host = host
        self.port = port
        self.timeout = timeout
        self.base_url = f"http://{host}:{port}"
        self.auth_token = resolve_auth_token(auth_token)

        # Configure session with retry logic
        self.session = requests.Session()
        retry_strategy = Retry(
            total=3,
            backoff_factor=0.5,
            status_forcelist=[502, 503, 504],
            # Only safe verbs are retried. Re-sending a POST/PATCH after a lost response
            # can apply a mutation twice (duplicate struct field, doubled comment), and
            # re-sending a DELETE turns a successful delete into a 404 on the retry.
            allowed_methods=["GET", "HEAD", "OPTIONS"]
        )
        adapter = HTTPAdapter(max_retries=retry_strategy, pool_connections=10, pool_maxsize=20)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

    def _headers(self, json_body: bool = False) -> Dict[str, str]:
        """Build the headers of a request.

        The bearer token is only sent when one is configured, so a plugin without
        authentication sees exactly the same requests as before.

        Args:
            json_body: True when the request carries a JSON body

        Returns:
            Header dictionary
        """
        headers = {
            "Accept": "application/json",
            "X-Request-ID": f"cli-{int(time.time() * 1000)}"
        }
        if json_body:
            headers["Content-Type"] = "application/json"
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        return headers

    def get(self, endpoint: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Make GET request to API.

        Args:
            endpoint: API endpoint path (without leading slash)
            params: Optional query parameters

        Returns:
            Parsed JSON response data

        Raises:
            GhidraConnectionError: If connection fails
            GhidraAPIError: If API returns error response
        """
        url = urljoin(self.base_url + "/", endpoint.lstrip("/"))
        headers = self._headers()

        try:
            response = self.session.get(
                url,
                params=params,
                headers=headers,
                timeout=self.timeout
            )
            return self._handle_response(response)
        except requests.exceptions.Timeout as e:
            raise GhidraConnectionError(f"Request timed out after {self.timeout}s") from e
        except requests.exceptions.ConnectionError as e:
            raise GhidraConnectionError(
                f"Failed to connect to {self.base_url}. "
                f"Is Ghidra running with the GhydraMCP plugin loaded?"
            ) from e
        except requests.exceptions.RequestException as e:
            raise GhidraConnectionError(f"Request failed: {e}") from e

    def post(
        self,
        endpoint: str,
        data: Optional[Dict[str, Any]] = None,
        json_data: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Make POST request to API.

        Args:
            endpoint: API endpoint path
            data: Optional form data
            json_data: Optional JSON payload
            params: Optional query parameters

        Returns:
            Parsed JSON response data

        Raises:
            GhidraConnectionError: If connection fails
            GhidraAPIError: If API returns error response
        """
        url = urljoin(self.base_url + "/", endpoint.lstrip("/"))
        headers = self._headers(json_body=json_data is not None)

        try:
            response = self.session.post(
                url,
                params=params,
                data=data,
                json=json_data,
                headers=headers,
                timeout=self.timeout
            )
            return self._handle_response(response)
        except requests.exceptions.Timeout as e:
            raise GhidraConnectionError(f"Request timed out after {self.timeout}s") from e
        except requests.exceptions.ConnectionError as e:
            raise GhidraConnectionError(
                f"Failed to connect to {self.base_url}"
            ) from e
        except requests.exceptions.RequestException as e:
            raise GhidraConnectionError(f"Request failed: {e}") from e

    def patch(
        self,
        endpoint: str,
        data: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Make PATCH request to API.

        Args:
            endpoint: API endpoint path
            data: Optional JSON payload

        Returns:
            Parsed JSON response data

        Raises:
            GhidraConnectionError: If connection fails
            GhidraAPIError: If API returns error response
        """
        url = urljoin(self.base_url + "/", endpoint.lstrip("/"))
        headers = self._headers(json_body=True)

        try:
            response = self.session.patch(
                url,
                json=data,
                headers=headers,
                timeout=self.timeout
            )
            return self._handle_response(response)
        except requests.exceptions.Timeout as e:
            raise GhidraConnectionError(f"Request timed out after {self.timeout}s") from e
        except requests.exceptions.ConnectionError as e:
            raise GhidraConnectionError(
                f"Failed to connect to {self.base_url}"
            ) from e
        except requests.exceptions.RequestException as e:
            raise GhidraConnectionError(f"Request failed: {e}") from e

    def put(
        self,
        endpoint: str,
        data: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Make PUT request to API.

        Args:
            endpoint: API endpoint path
            data: Optional JSON payload

        Returns:
            Parsed JSON response data

        Raises:
            GhidraConnectionError: If connection fails
            GhidraAPIError: If API returns error response
        """
        url = urljoin(self.base_url + "/", endpoint.lstrip("/"))
        headers = self._headers(json_body=True)

        try:
            response = self.session.put(
                url,
                json=data,
                headers=headers,
                timeout=self.timeout
            )
            return self._handle_response(response)
        except requests.exceptions.Timeout as e:
            raise GhidraConnectionError(f"Request timed out after {self.timeout}s") from e
        except requests.exceptions.ConnectionError as e:
            raise GhidraConnectionError(
                f"Failed to connect to {self.base_url}"
            ) from e
        except requests.exceptions.RequestException as e:
            raise GhidraConnectionError(f"Request failed: {e}") from e

    def delete(self, endpoint: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Make DELETE request to API.

        Args:
            endpoint: API endpoint path
            params: Optional query parameters (e.g. {"force": "true"})

        Returns:
            Parsed JSON response data

        Raises:
            GhidraConnectionError: If connection fails
            GhidraAPIError: If API returns error response
        """
        url = urljoin(self.base_url + "/", endpoint.lstrip("/"))
        headers = self._headers()

        try:
            response = self.session.delete(
                url,
                params=params,
                headers=headers,
                timeout=self.timeout
            )
            return self._handle_response(response)
        except requests.exceptions.Timeout as e:
            raise GhidraConnectionError(f"Request timed out after {self.timeout}s") from e
        except requests.exceptions.ConnectionError as e:
            raise GhidraConnectionError(
                f"Failed to connect to {self.base_url}"
            ) from e
        except requests.exceptions.RequestException as e:
            raise GhidraConnectionError(f"Request failed: {e}") from e

    def _handle_response(self, response: requests.Response) -> Dict[str, Any]:
        """Parse and validate HTTP response.

        Args:
            response: HTTP response object

        Returns:
            Parsed JSON data

        Raises:
            GhidraAPIError: If response indicates error
            GhidraConnectionError: If response is invalid
        """
        # Handle non-OK HTTP status
        if response.status_code >= 400:
            try:
                error_data = response.json()
                if isinstance(error_data, dict):
                    error = error_data.get("error", {})
                    if isinstance(error, dict):
                        raise GhidraAPIError(
                            error.get("message", "Unknown error"),
                            error.get("code", "HTTP_ERROR")
                        )
                    raise GhidraAPIError(str(error), "HTTP_ERROR")
            except requests.exceptions.JSONDecodeError:
                pass
            raise GhidraAPIError(
                f"HTTP {response.status_code}: {response.text[:200]}",
                f"HTTP_{response.status_code}"
            )

        # 204 No Content (or any success with an empty body): the plugin answers some
        # DELETEs without a payload (structs, functions, symbols). Treat that as a
        # successful empty result instead of failing to parse JSON.
        if response.status_code == 204 or not response.content:
            return {"success": True, "result": {}, "status_code": response.status_code}

        # Parse JSON response
        try:
            data = response.json()
        except requests.exceptions.JSONDecodeError as e:
            raise GhidraConnectionError(
                f"Invalid JSON response: {response.text[:200]}"
            ) from e

        # Validate response structure
        if not isinstance(data, dict):
            raise GhidraAPIError("Invalid response format: expected JSON object", "INVALID_FORMAT")

        # Check for API-level errors
        if not data.get("success", False):
            error = data.get("error", {})
            if isinstance(error, dict):
                raise GhidraAPIError(
                    error.get("message", "Unknown error"),
                    error.get("code", "UNKNOWN")
                )
            raise GhidraAPIError(str(error), "UNKNOWN")

        return data

    def close(self):
        """Close the HTTP session."""
        self.session.close()

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()
