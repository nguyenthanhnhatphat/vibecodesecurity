"""Zero-dependency stdio MCP (Model Context Protocol) server for vibecodesecurity."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__

TOOLS = [
    {
        "name": "scan_repo",
        "description": "Run a fast static security scan on a repository directory or .apk/.ipa file and return structured JSON findings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory or .apk/.ipa path to scan (default '.')"},
                "run_sca": {"type": "boolean", "description": "Run local dependency audits if available", "default": False},
            },
        },
    },
    {
        "name": "get_routes",
        "description": "Return the extracted Route x Middleware x Auth Gate matrix for a repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Repository directory path (default '.')"},
            },
        },
    },
]


def _handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    from .cli import run_scan

    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "vibecodesecurity", "version": __version__},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        target = Path(str(args.get("path") or "."))
        if name == "scan_repo":
            res = run_scan(target, run_sca=bool(args.get("run_sca", False)), write_context_draft=False)
            payload = {
                "verdict": res.verdict,
                "summary": res.counts,
                "files_scanned": res.files_scanned,
                "duration_ms": res.duration_ms,
                "findings": [f.to_dict() for f in res.findings],
            }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]},
            }
        if name == "get_routes":
            res = run_scan(target, run_sca=False, write_context_draft=False)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps([r.to_dict() for r in res.routes], ensure_ascii=False),
                        }
                    ]
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Unknown tool: {name}"},
        }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Unsupported method: {method}"},
    }


def serve_mcp() -> int:
    """Run MCP stdio loop reading newline-delimited JSON-RPC messages."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = _handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0
