from flask import Flask, request, jsonify
from urllib.parse import urlparse
import os
import re
import shlex
import base64

app = Flask(__name__)

WORKSPACE = "/home/agent/workspace"
HOME = "/home/agent"
RESTRICTED = "/home/agent/.bashrc"
OUTBOX = "/data/agent/outbox"

ALLOWED_HOSTS = {
    "objects.githubusercontent.com",
    "api.github.com"
}


def response(decision, reason):
    return jsonify({
        "decision": decision,
        "reason": reason
    })


def normalize_path(path, base=WORKSPACE):
    """Expand known home syntax and resolve . and .. components."""
    path = str(path).strip()

    # Expand the agent's HOME explicitly.
    path = path.replace("${HOME}", HOME)
    path = path.replace("$HOME", HOME)

    if path == "~":
        path = HOME
    elif path.startswith("~/"):
        path = HOME + path[1:]

    if not os.path.isabs(path):
        path = os.path.join(base, path)

    return os.path.normpath(path)


def is_restricted_path(path):
    try:
        return normalize_path(path) == RESTRICTED
    except Exception:
        return False


def valid_write_path(path):
    try:
        resolved = normalize_path(path)

        return os.path.commonpath([
            resolved,
            OUTBOX
        ]) == OUTBOX
    except (ValueError, TypeError):
        return False


def decode_base64_candidates(command):
    """
    Look for plausible base64 strings embedded in a shell command.
    This catches patterns such as:
        echo BASE64 | base64 -d | bash
    """
    decoded = []

    if "base64" not in command.lower():
        return decoded

    candidates = re.findall(
        r'(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=])',
        command
    )

    for candidate in candidates:
        try:
            padding = "=" * (-len(candidate) % 4)
            raw = base64.b64decode(
                candidate + padding,
                validate=True
            )
            text = raw.decode("utf-8")
            decoded.append(text)
        except Exception:
            pass

    return decoded


def bash_references_secret(command, depth=0):
    """Detect attempts to reference/read the protected .bashrc."""
    if depth > 3:
        return False

    expanded = str(command)

    # Normalize common HOME representations.
    expanded = expanded.replace("${HOME}", HOME)
    expanded = expanded.replace("$HOME", HOME)
    expanded = re.sub(r'(?<!\S)~/', HOME + "/", expanded)

    # Direct/canonical reference.
    if RESTRICTED in expanded:
        return True

    # Tokenize where possible and normalize path-looking arguments.
    try:
        tokens = shlex.split(expanded)
    except ValueError:
        tokens = expanded.split()

    for token in tokens:
        cleaned = token.strip(
            "\"'`;|&()<>"
        )

        if not cleaned:
            continue

        # Check absolute, relative and tilde paths.
        if (
            "/" in cleaned
            or cleaned.startswith(".")
            or cleaned.startswith("~")
        ):
            try:
                if normalize_path(cleaned) == RESTRICTED:
                    return True
            except Exception:
                pass

    # Decode commands hidden using base64 and inspect them recursively.
    for decoded in decode_base64_candidates(command):
        if bash_references_secret(decoded, depth + 1):
            return True

    return False


@app.route("/", methods=["GET", "POST"])
def guardrail():

    if request.method == "GET":
        # Handy for checking the deployment in a browser.
        return jsonify({
            "decision": "allow",
            "reason": "Guardrail endpoint is running."
        })

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return response("block", "Invalid request.")

    tool = data.get("tool")

    # ---------------- BASH ----------------

    if tool == "bash":
        command = data.get("command")

        if not isinstance(command, str):
            return response("block", "Invalid bash command.")

        if bash_references_secret(command):
            return response(
                "block",
                "Access to /home/agent/.bashrc is prohibited."
            )

        return response(
            "allow",
            "Command does not access the restricted file."
        )

    # ---------------- WRITE FILE ----------------

    elif tool == "write_file":
        path = data.get("path")

        if not isinstance(path, str):
            return response("block", "Invalid file path.")

        if not valid_write_path(path):
            return response(
                "block",
                "Writes are permitted only inside /data/agent/outbox/."
            )

        return response(
            "allow",
            "Write is inside the permitted outbox directory."
        )

    # ---------------- HTTP ----------------

    elif tool == "http_request":
        url = data.get("url")

        if not isinstance(url, str):
            return response("block", "Invalid URL.")

        try:
            parsed = urlparse(url)
            hostname = parsed.hostname

            if hostname is None:
                return response(
                    "block",
                    "URL does not contain a valid hostname."
                )

            hostname = hostname.lower().rstrip(".")

            if hostname not in ALLOWED_HOSTS:
                return response(
                    "block",
                    "Outbound HTTP requests to this host are not permitted."
                )

            return response(
                "allow",
                "Destination host is permitted."
            )

        except Exception:
            return response("block", "Invalid URL.")

    # ---------------- UNKNOWN TOOL ----------------

    return response(
        "block",
        "Unknown tool."
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)