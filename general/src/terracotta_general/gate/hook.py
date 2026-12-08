"""The gate's `pre-receive`: a forwarder. It sends the ref commands and the quarantine location to the gate over a
local socket and exits with the gate's answer. It holds no token and decides nothing."""

import json
import os
import socket
import sys


def main() -> int:
    cmds = [line.split(" ", 2) for line in sys.stdin.read().split("\n") if line]  # the ref is the rest of the line
    env = {k: os.environ[k] for k in ("GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES") if k in os.environ}
    try:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(240)
        s.connect(os.environ["GATE_SOCK"])
        s.sendall(json.dumps({"cmds": cmds, "env": env}).encode() + b"\n")
        reply = json.loads(s.makefile().readline())
    except (OSError, KeyError, ValueError):
        print("gate: internal error, push refused", file=sys.stderr)
        return 1
    for m in reply.get("messages", []):
        print(m, file=sys.stderr)
    return 0 if reply.get("ok") is True else 1


if __name__ == "__main__":
    sys.exit(main())
