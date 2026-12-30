"""Pass the browser's session ID to OpenFortiVPN inside its own namespace."""

import http.client
import re
import sys
import time


def main():
    port = int(sys.argv[1])
    session_id = sys.stdin.readline(952).rstrip("\r\n")
    if not re.fullmatch(r"[A-Za-z0-9-]{1,950}", session_id):
        return 1

    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            connection.connect()
        except ConnectionRefusedError:
            time.sleep(0.1)
            continue
        except OSError:
            return 1

        try:
            connection.request("GET", f"/?id={session_id}")
            return 0 if 200 <= connection.getresponse().status < 300 else 1
        except (OSError, http.client.HTTPException):
            return 1
        finally:
            connection.close()

    return 1


if __name__ == "__main__":
    sys.exit(main())
