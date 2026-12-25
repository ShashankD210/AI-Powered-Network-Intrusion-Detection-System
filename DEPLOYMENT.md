# Linux deployment and production-readiness runbook

This runbook separates checks that can be performed from a repository checkout from checks that require an authorized Linux sensor host and representative labeled traffic. The default Compose file is a **local/development stack**, not a production security profile.

## 1. Host and configuration preflight

Use a supported Linux host where you are authorized to inspect the selected network interface. Install Docker Engine with the Compose plugin, Python 3.10+, and the repository's Python dependencies.

Create a private runtime environment file; do not commit it:

```bash
cp .env.compose.example .env
chmod 600 .env
python3 - <<'PY'
import json, secrets
roles = ("viewer", "analyst", "operator", "admin")
print("NIDS_API_TOKENS=" + json.dumps({secrets.token_urlsafe(48): role for role in roles}))
PY
```

Copy the generated `NIDS_API_TOKENS=...` line into `.env`, replace the interface with an interface that exists on this host, and set `NIDS_MODEL_PATH` to the trained model directory. Set `NIDS_CORS_ORIGINS` to the exact trusted browser origins; do not use a wildcard.

Run the read-only preflight:

```bash
bash scripts/deploy_preflight.sh --interface eth0 --model-dir ./models
```

To validate a labeled CSV before training:

```bash
bash scripts/deploy_preflight.sh --dataset /secure/path/train-flows.csv --interface "$NIDS_INTERFACE" --model-dir "$NIDS_MODEL_PATH"
```

The preflight checks Docker/Compose availability, the selected host interface, environment-file permissions (rejecting symlinks and group/other access), four unique role tokens, explicit non-wildcard CORS origins, required model artifacts, optional CSV schema/class counts, and Compose interpolation. Keep `.env` readable only by its owner (`chmod 600 .env`). It never starts containers, changes host settings, or captures packets. It checks column presence and minimum label counts, not data provenance or label correctness.

## 2. Prepare representative data and evaluate honestly

The trainer expects the exact versioned `flow-v1` feature columns plus `true_label` (0 benign, 1 malicious). The training script internally creates a stratified 20% validation split, but a separate untouched holdout is still required for a defensible final result. Split by time, host, campaign, or capture session where appropriate to reduce leakage; do not randomly mix near-duplicate flows across train and holdout.

Keep the independent holdout file outside the training directory and do not use it for tuning. Protect packet captures and labels as sensitive security data.

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r config/requirements.txt
python scripts/train_nids_model.py \
  --dataset /secure/path/train-flows.csv \
  --model-dir ./models
python -m src.nids_evaluation \
  --dataset /secure/path/holdout-flows.csv \
  --model-dir ./models \
  --output ./evaluation/holdout-results.jsonl
```

Record the dataset provenance, collection window, label source, class balance, feature extraction version, model metadata, and exact holdout definition alongside the metrics. Report at least TP, FP, TN, FN, false-positive rate (FP/(FP+TN)), false-negative rate (FN/(FN+TP)), precision, recall, F1, and sample counts. The training and evaluation commands report confusion counts, class support, FPR, and FNR directly. A rate is `null` when its denominator class is absent (for example, FNR when the holdout contains no malicious samples); such a dataset is not sufficient to claim that rate. Never present fixture tests, the trainer's internal split, or reviewed-alert feedback as a substitute for independent holdout results.

## 3. Start and verify the development Compose stack

After a compatible model is present and the environment is configured:

```bash
docker compose --env-file .env config --quiet
docker compose --env-file .env up -d
docker compose --env-file .env --profile observability up -d
docker compose --env-file .env --profile sensors up -d
docker compose --env-file .env ps
docker compose --env-file .env logs --tail=200 kafka elasticsearch api inference suricata zeek
```

The `sensors` profile uses host networking and elevated packet-capture capabilities. Enable it only on a host and interface you are authorized to monitor. Confirm the interface name before starting sensors. Do not enable inline blocking/IPS as part of this IDS validation.

Verify service health and delivery from the host:

```bash
curl --fail http://127.0.0.1:9200/_cluster/health
docker compose --env-file .env exec kafka \
  /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka:9092 --list
```

Use the actual topic names configured by the current inference pipeline and inspect their offsets/messages with the Kafka CLI. Confirm that Elasticsearch contains newly ingested event/alert documents, not just a healthy cluster response. Correlate one benign and one authorized test event across the sensor log, inference logs, Kafka, Elasticsearch, and the local ML alert log. Record timestamps and source labels. A running container or a successful health check alone does not prove end-to-end delivery.

For packet capture, verify the container's effective capabilities and host interface, then confirm Suricata EVE and Zeek connection logs are being appended. Avoid broad `privileged: true`; retain only the documented network capabilities and restrict host access.

## 4. Production security gate — do not skip

The checked-in `docker-compose.yml` intentionally has Elasticsearch security disabled and uses plaintext Kafka/Elasticsearch traffic on the private Compose network. Port publishing is loopback-bound, but loopback binding is not a substitute for service authentication, encryption, host firewall policy, or a production network design.

**Do not expose this Compose stack to the internet or an untrusted network.** Before production use, complete and test all of the following as a separate environment-specific security change:

- Enable Elasticsearch authentication and TLS, provision certificates from your organization/CA, and configure the API, inference worker, and Fluent Bit output to authenticate and verify the Elasticsearch certificate. The current stack's HTTP/no-auth Elasticsearch clients are not compatible with simply toggling Elasticsearch security on.
- Configure Kafka TLS and client authentication (for example SASL_SSL with per-service principals/ACLs), then configure every producer/consumer and health check consistently. The current PLAINTEXT listener is development-only.
- Terminate public API TLS at a maintained reverse proxy or ingress with valid certificates, strong TLS policy, authentication/rate limiting, and an explicit route allowlist. Keep API, Kafka, Elasticsearch, Prometheus, and Grafana unpublished or restricted to a private management network.
- Store API tokens, broker credentials, and certificates in an approved secret manager or Docker secrets; rotate them. Never put credentials, private keys, certificates with private keys, captures, or trained private traffic artifacts in Git.
- Apply host firewall rules, least-privilege service accounts, resource limits, volume permissions, image pinning/scanning, backups, retention controls, and audit logging. Limit packet-capture permissions to the sensor process.
- Test certificate rotation, credential rotation, restore, failover, incident response, and external exposure from a separate authorized security test.

Until these changes are implemented and independently verified, treat this Compose file as a local lab stack only.

## 5. Acceptance evidence to collect on the deployment host

Attach sanitized output (remove tokens, IPs/hostnames if sensitive, and payload data) to the deployment record:

1. `docker compose ps` and service health/log excerpts.
2. Suricata EVE and Zeek conn.log append evidence plus source-attributed inference events.
3. Kafka topic/offset evidence and Elasticsearch document counts for the same test window.
4. Host interface and packet-capture permission checks.
5. Model metadata, dataset provenance, independent holdout sample counts, and full confusion matrix / FPR / FNR.
6. TLS/authentication verification and a network exposure review.

Stop the stack with `docker compose --env-file .env down` when finished. Add `-v` only when intentionally deleting persistent Kafka, Elasticsearch, logs, and Grafana data.
