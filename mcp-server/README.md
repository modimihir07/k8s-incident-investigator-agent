# Read-Only Kubernetes MCP Server

Exposes the four validated, strictly read-only Kubernetes investigation tools over the Model Context Protocol (MCP) JSON-RPC 2.0 interface (`POST /mcp`, `GET /healthz`):

- `get_pod_logs`
- `get_pod_events`
- `get_deployment_history`
- `get_nodes_info`

Every call reuses `app/tools.py` directly, keeping `shell=False`, RFC 1123 name validation, timeouts, byte/event/revision/node caps, and secret redaction enabled.

## Run Locally

```bash
python mcp-server/server.py --host 127.0.0.1 --port 8090
```

Test health and tool discovery:
```bash
curl http://127.0.0.1:8090/healthz
curl -s http://127.0.0.1:8090/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Deploy to GKE

1. Build and push the image:
   ```bash
   docker build -f mcp-server/Dockerfile -t us-east1-docker.pkg.dev/<YOUR_GCP_PROJECT_ID>/k8s-agent-images/k8s-mcp-server:latest .
   docker push us-east1-docker.pkg.dev/<YOUR_GCP_PROJECT_ID>/k8s-agent-images/k8s-mcp-server:latest
   ```
2. Update `<YOUR_GCP_PROJECT_ID>` in `mcp-server/k8s/mcp-server-deployment.yaml` and apply:
   ```bash
   kubectl apply -f mcp-server/k8s/mcp-server-deployment.yaml
   ```
3. Point Agent Runtime at the MCP server URL via `K8S_MCP_SERVER_URL`:
   ```bash
   agents-cli deploy \
     --project <YOUR_GCP_PROJECT_ID> \
     --region us-east1 \
     --update-env-vars K8S_MCP_SERVER_URL=http://<MCP_INTERNAL_HOST>:8090/mcp
   ```
