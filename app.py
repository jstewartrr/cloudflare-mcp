"""
Cloudflare MCP Connector
=========================
MCP server for Cloudflare Pages, DNS zones, DNS records, and SSL management.

Author: ABBI (Adaptive Second Brain Intelligence)
"""

import os
import json
import httpx
from flask import Flask, request, jsonify
from flask_cors import CORS
import logging
from datetime import datetime

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app, origins="*")

CF_API_TOKEN = os.environ.get("CLOUDFLARE_API_TOKEN", "")
CF_ACCOUNT_ID = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
BASE_URL = "https://api.cloudflare.com/client/v4"

def cf_request(method: str, endpoint: str, data: dict = None, params: dict = None) -> dict:
    """Make authenticated request to Cloudflare API"""
    headers = {
        "Authorization": f"Bearer {CF_API_TOKEN}",
        "Content-Type": "application/json"
    }
    url = f"{BASE_URL}{endpoint}"
    
    try:
        with httpx.Client(timeout=30.0) as client:
            if method == "GET":
                response = client.get(url, headers=headers, params=params)
            elif method == "POST":
                response = client.post(url, headers=headers, json=data, params=params)
            elif method == "PATCH":
                response = client.patch(url, headers=headers, json=data, params=params)
            elif method == "PUT":
                response = client.put(url, headers=headers, json=data, params=params)
            elif method == "DELETE":
                response = client.delete(url, headers=headers, params=params)
            else:
                return {"success": False, "error": f"Unknown method: {method}"}
            
            result = response.json()
            return result
    except Exception as e:
        return {"success": False, "error": str(e)}

TOOLS = [
    # Pages
    {
        "name": "list_pages_projects",
        "description": "List all Cloudflare Pages projects",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "get_pages_project",
        "description": "Get details of a Pages project",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_name": {"type": "string", "description": "Project name"}
            },
            "required": ["project_name"]
        }
    },
    {
        "name": "list_pages_deployments",
        "description": "List deployments for a Pages project",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_name": {"type": "string", "description": "Project name"}
            },
            "required": ["project_name"]
        }
    },
    {
        "name": "delete_pages_deployment",
        "description": "Delete a Pages deployment",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_name": {"type": "string", "description": "Project name"},
                "deployment_id": {"type": "string", "description": "Deployment ID"}
            },
            "required": ["project_name", "deployment_id"]
        }
    },
    # DNS Zones
    {
        "name": "list_zones",
        "description": "List all DNS zones in the account",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Filter by zone name"},
                "status": {"type": "string", "enum": ["active", "pending", "initializing", "moved", "deleted", "deactivated"]}
            }
        }
    },
    {
        "name": "get_zone",
        "description": "Get details of a specific zone",
        "inputSchema": {
            "type": "object",
            "properties": {
                "zone_id": {"type": "string", "description": "Zone ID"}
            },
            "required": ["zone_id"]
        }
    },
    {
        "name": "create_zone",
        "description": "Create a new DNS zone",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Domain name"},
                "type": {"type": "string", "enum": ["full", "partial"], "default": "full"}
            },
            "required": ["name"]
        }
    },
    # DNS Records
    {
        "name": "list_dns_records",
        "description": "List DNS records for a zone",
        "inputSchema": {
            "type": "object",
            "properties": {
                "zone_id": {"type": "string", "description": "Zone ID"},
                "type": {"type": "string", "description": "Record type filter (A, AAAA, CNAME, MX, TXT, etc.)"},
                "name": {"type": "string", "description": "Record name filter"}
            },
            "required": ["zone_id"]
        }
    },
    {
        "name": "create_dns_record",
        "description": "Create a new DNS record",
        "inputSchema": {
            "type": "object",
            "properties": {
                "zone_id": {"type": "string", "description": "Zone ID"},
                "type": {"type": "string", "description": "Record type (A, AAAA, CNAME, MX, TXT, etc.)"},
                "name": {"type": "string", "description": "Record name (@ for root)"},
                "content": {"type": "string", "description": "Record content/value"},
                "ttl": {"type": "integer", "default": 1, "description": "TTL in seconds (1 = auto)"},
                "proxied": {"type": "boolean", "default": False, "description": "Enable Cloudflare proxy"},
                "priority": {"type": "integer", "description": "Priority (for MX records)"}
            },
            "required": ["zone_id", "type", "name", "content"]
        }
    },
    {
        "name": "update_dns_record",
        "description": "Update an existing DNS record",
        "inputSchema": {
            "type": "object",
            "properties": {
                "zone_id": {"type": "string", "description": "Zone ID"},
                "record_id": {"type": "string", "description": "DNS record ID"},
                "type": {"type": "string", "description": "Record type"},
                "name": {"type": "string", "description": "Record name"},
                "content": {"type": "string", "description": "Record content"},
                "ttl": {"type": "integer", "description": "TTL in seconds"},
                "proxied": {"type": "boolean", "description": "Enable Cloudflare proxy"}
            },
            "required": ["zone_id", "record_id", "type", "name", "content"]
        }
    },
    {
        "name": "delete_dns_record",
        "description": "Delete a DNS record",
        "inputSchema": {
            "type": "object",
            "properties": {
                "zone_id": {"type": "string", "description": "Zone ID"},
                "record_id": {"type": "string", "description": "DNS record ID"}
            },
            "required": ["zone_id", "record_id"]
        }
    },
    # SSL/TLS
    {
        "name": "get_ssl_settings",
        "description": "Get SSL/TLS settings for a zone",
        "inputSchema": {
            "type": "object",
            "properties": {
                "zone_id": {"type": "string", "description": "Zone ID"}
            },
            "required": ["zone_id"]
        }
    },
    {
        "name": "update_ssl_settings",
        "description": "Update SSL/TLS mode for a zone",
        "inputSchema": {
            "type": "object",
            "properties": {
                "zone_id": {"type": "string", "description": "Zone ID"},
                "mode": {"type": "string", "enum": ["off", "flexible", "full", "strict"], "description": "SSL mode"}
            },
            "required": ["zone_id", "mode"]
        }
    },
    # Purge Cache
    {
        "name": "purge_cache",
        "description": "Purge cache for a zone (all or specific URLs)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "zone_id": {"type": "string", "description": "Zone ID"},
                "purge_everything": {"type": "boolean", "default": False, "description": "Purge all cached content"},
                "files": {"type": "array", "items": {"type": "string"}, "description": "Specific URLs to purge"}
            },
            "required": ["zone_id"]
        }
    },
    # Account
    {
        "name": "verify_token",
        "description": "Verify API token and get account info",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    }
]

def handle_tool_call(name: str, args: dict) -> dict:
    """Execute tool and return result"""
    try:
        # Pages
        if name == "list_pages_projects":
            result = cf_request("GET", f"/accounts/{CF_ACCOUNT_ID}/pages/projects")
            
        elif name == "get_pages_project":
            result = cf_request("GET", f"/accounts/{CF_ACCOUNT_ID}/pages/projects/{args['project_name']}")
            
        elif name == "list_pages_deployments":
            result = cf_request("GET", f"/accounts/{CF_ACCOUNT_ID}/pages/projects/{args['project_name']}/deployments")
            
        elif name == "delete_pages_deployment":
            result = cf_request("DELETE", f"/accounts/{CF_ACCOUNT_ID}/pages/projects/{args['project_name']}/deployments/{args['deployment_id']}")
            
        # Zones
        elif name == "list_zones":
            params = {}
            if args.get("name"):
                params["name"] = args["name"]
            if args.get("status"):
                params["status"] = args["status"]
            result = cf_request("GET", "/zones", params=params)
            
        elif name == "get_zone":
            result = cf_request("GET", f"/zones/{args['zone_id']}")
            
        elif name == "create_zone":
            data = {
                "name": args["name"],
                "account": {"id": CF_ACCOUNT_ID},
                "type": args.get("type", "full")
            }
            result = cf_request("POST", "/zones", data=data)
            
        # DNS Records
        elif name == "list_dns_records":
            params = {}
            if args.get("type"):
                params["type"] = args["type"]
            if args.get("name"):
                params["name"] = args["name"]
            result = cf_request("GET", f"/zones/{args['zone_id']}/dns_records", params=params)
            
        elif name == "create_dns_record":
            data = {
                "type": args["type"],
                "name": args["name"],
                "content": args["content"],
                "ttl": args.get("ttl", 1),
                "proxied": args.get("proxied", False)
            }
            if args.get("priority"):
                data["priority"] = args["priority"]
            result = cf_request("POST", f"/zones/{args['zone_id']}/dns_records", data=data)
            
        elif name == "update_dns_record":
            data = {
                "type": args["type"],
                "name": args["name"],
                "content": args["content"]
            }
            if args.get("ttl"):
                data["ttl"] = args["ttl"]
            if "proxied" in args:
                data["proxied"] = args["proxied"]
            result = cf_request("PUT", f"/zones/{args['zone_id']}/dns_records/{args['record_id']}", data=data)
            
        elif name == "delete_dns_record":
            result = cf_request("DELETE", f"/zones/{args['zone_id']}/dns_records/{args['record_id']}")
            
        # SSL
        elif name == "get_ssl_settings":
            result = cf_request("GET", f"/zones/{args['zone_id']}/settings/ssl")
            
        elif name == "update_ssl_settings":
            result = cf_request("PATCH", f"/zones/{args['zone_id']}/settings/ssl", data={"value": args["mode"]})
            
        # Cache
        elif name == "purge_cache":
            if args.get("purge_everything"):
                data = {"purge_everything": True}
            elif args.get("files"):
                data = {"files": args["files"]}
            else:
                return {"content": [{"type": "text", "text": "Must specify purge_everything or files"}], "isError": True}
            result = cf_request("POST", f"/zones/{args['zone_id']}/purge_cache", data=data)
            
        # Account
        elif name == "verify_token":
            result = cf_request("GET", "/user/tokens/verify")
            
        else:
            return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}
        
        return {"content": [{"type": "text", "text": json.dumps(result, indent=2, default=str)}]}
        
    except Exception as e:
        logger.error(f"Tool error {name}: {e}")
        return {"content": [{"type": "text", "text": f"Error: {str(e)}"}], "isError": True}

def process_mcp_message(data: dict) -> dict:
    method = data.get("method", "")
    params = data.get("params", {})
    request_id = data.get("id", 1)
    
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": "cloudflare-mcp", "version": "1.0.0"}
            }
        }
    elif method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}}
    elif method == "tools/call":
        result = handle_tool_call(params.get("name", ""), params.get("arguments", {}))
        return {"jsonrpc": "2.0", "id": request_id, "result": result}
    elif method == "notifications/initialized":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    else:
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

@app.route("/", methods=["GET"])
def health():
    return jsonify({
        "status": "healthy",
        "service": "cloudflare-mcp",
        "version": "1.0.0",
        "tools": len(TOOLS),
        "account_id": CF_ACCOUNT_ID[:8] + "..." if CF_ACCOUNT_ID else "not set"
    })

@app.route("/mcp", methods=["POST"])
def mcp_handler():
    try:
        data = request.get_json()
        if not data:
            return jsonify({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}), 400
        response = process_mcp_message(data)
        return jsonify(response)
    except Exception as e:
        logger.error(f"MCP handler error: {e}")
        return jsonify({"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": str(e)}}), 500

if __name__ == "__main__":
    logger.info("Cloudflare MCP starting...")
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port, debug=False)
