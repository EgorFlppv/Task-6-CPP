import json
import subprocess
import sys
import os

HISTVIEW_PATH = os.environ.get(
    "HISTVIEW_PATH",
    r"C:\Users\дом\source\repos\Task6\Task6\build\Release\histview.exe"
)

TOOLS = [
    {
        "name": "histview",
        "description": "Token-efficient browser history analyzer. Use --compact --domains --top 10 by default.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Command-line arguments for histview (e.g., ['--domains', '--top', '10', '--compact'])"
                }
            },
            "required": ["args"]
        }
    }
]

def run_histview(args):
    """Execute histview with given arguments."""
    try:
        result = subprocess.run(
            [HISTVIEW_PATH] + args,
            capture_output=True,
            text=True,
            timeout=30
        )
        return {"content": [{"type": "text", "text": result.stdout}], "isError": False}
    except subprocess.TimeoutExpired:
        return {"content": [{"type": "text", "text": "Error: timeout"}], "isError": True}
    except Exception as e:
        return {"content": [{"type": "text", "text": f"Error: {str(e)}"}], "isError": True}

def main():
    """MCP server loop: read JSON-RPC from stdin, respond to stdout."""
    for line in sys.stdin:
        try:
            request = json.loads(line.strip())
            method = request.get("method")
            req_id = request.get("id")

            if method == "initialize":
                response = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "histview-mcp", "version": "1.0.0"}
                    }
                }
                print(json.dumps(response), flush=True)

            elif method == "tools/list":
                response = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
                print(json.dumps(response), flush=True)

            elif method == "tools/call":
                tool_name = request["params"]["name"]
                arguments = request["params"]["arguments"]
                if tool_name == "histview":
                    result = run_histview(arguments.get("args", []))
                    response = {"jsonrpc": "2.0", "id": req_id, "result": result}
                else:
                    response = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"}}
                print(json.dumps(response), flush=True)

        except Exception as e:
            error_response = {"jsonrpc": "2.0", "error": {"code": -32700, "message": str(e)}}
            print(json.dumps(error_response), flush=True)

if __name__ == "__main__":
    main()