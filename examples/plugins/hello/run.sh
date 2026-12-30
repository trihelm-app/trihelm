#!/bin/sh
# One-shot Trihelm plugin protocol: read one JSON-RPC request line, write one response line.
IFS= read -r line || exit 1
python3 - "$line" <<'PY'
import json, os, sys
req = json.loads(sys.argv[1])
method = req.get("method")
params = req.get("params") or {}
if method == "greet":
    name = params.get("name", "world") if isinstance(params, dict) else "world"
    result = {"greeting": f"Hello, {name}!", "plugin": os.environ.get("TRIHELM_PLUGIN_ID")}
elif method == "echo":
    result = {"echo": params, "plugin": os.environ.get("TRIHELM_PLUGIN_ID")}
else:
    print(json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "error": {"code": -32601, "message": "unknown method"}}))
    raise SystemExit(0)
print(json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": result}))
PY
