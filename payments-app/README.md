# payments-app (OOMKilled Demo)

A minimal Kubernetes demo application configured with an intentionally low memory limit (`64Mi`) so the pod reliably terminates with **`OOMKilled` (exit code `137`)** for practicing incident investigation with `k8s-log-investigator`.

## Files
- `deployment.yaml` — Deployment `payments-app` (`python:3.12-alpine`, container `payments-api`) that logs startup progress and allocates memory in `1MiB` chunks until hitting the `64Mi` cgroup limit.
- `service.yaml` — `ClusterIP` Service exposing port `80` → `targetPort: 8080`.

## Deploy
```bash
kubectl apply -f deployment.yaml
kubectl apply -f service.yaml
```

## Verify OOMKilled
```bash
kubectl get pods -l app=payments-app
kubectl describe pod -l app=payments-app
kubectl logs -l app=payments-app --previous
```

## Investigate with `k8s-log-investigator`
```bash
agents-cli run "identify issue with the pod <payments-app-pod-name>" --url http://127.0.0.1:18080 --mode adk
```

## Fix the Issue
Increase `resources.limits.memory` (e.g., to `128Mi`) and `resources.requests.memory` (e.g., to `64Mi`) in `deployment.yaml`, then re-apply:
```bash
kubectl apply -f deployment.yaml
kubectl rollout status deployment/payments-app
```

## Clean Up
```bash
kubectl delete -f service.yaml -f deployment.yaml
```
