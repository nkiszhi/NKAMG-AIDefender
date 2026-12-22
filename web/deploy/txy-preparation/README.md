# TXY report infrastructure

Deployed on 2026-12-13 from the local `codex/login-system` checkout.

## Services

| Container | Version | Loopback endpoint | Persistence | Limit |
|---|---|---|---|---|
| aidefender-trace-search | OpenSearch 2.19.2 | https://127.0.0.1:19220 | /srv/aidefender/search/opensearch | 3 GiB / 2 CPUs, JVM heap 1 GiB |
| aidefender-ai | llama.cpp, Qwen2.5-3B-Instruct Q4_K_M | http://127.0.0.1:18080 | /srv/aidefender/models (read-only) | 4 GiB / 2 CPUs, context 2048, concurrency 1 |

`compose.yaml` pins the search and AI image digests. Deployment directory is `/srv/aidefender/deploy/report-infra`. Search uses a dedicated private CA and authenticated service identities. The private `.env` has mode 600 and is provisioned only on TXY. Keep credentials, CA private key and admin key out of source control.

## Provisioning order

Use these steps only for a fresh deployment after reviewing the target and existing volumes.

1. Verify SSH host identity, current resources, free ports and existing workloads.
2. Create persistent directories, give the OpenSearch data directory to UID 1000, and copy this preparation package.
3. Run `python3 initialize.py --credentials-only` to create the protected credentials file.
4. Place the pinned images on the server. For an offline image transfer, verify the archive SHA256 before `docker load` and verify the loaded image digest.
5. Run `python3 prepare_search.py` once to generate the private CA, server/admin certificates and admin-only bootstrap security files. This requires existing Python bcrypt and OpenSSL.
6. Transfer the model using a temporary filename. Check its SHA256 against the verified source before publishing the final filename.
7. Run `docker compose up -d --pull never` from the deployment directory, wait for health checks, then run `python3 initialize.py` and `python3 verify.py`.

Security initialization files are bootstrap inputs. Later permission and certificate maintenance requires checking live state and planning a controlled update. The search node disables mmap to operate within the host's existing vm.max_map_count setting. `prepare_search.py` mounts only the node certificate, node key and CA certificate into the service. CA and administrator private keys stay on the host.

## Data and acceptance

The active report path is OpenSearch plus JSON files. `trace-samples-v1` and alias `trace-samples` contain 10 sample documents. `/srv/aidefender/reports/report_catalog.json` identifies 24 JSON reports in `/srv/aidefender/reports/staging/batch-20261213-small/`. `report_store.py` checks filenames, byte counts, report checksums and internal sample identities. Run it to verify all cataloged reports without model inference.

The dedicated report MySQL container was removed on 2026-12-13 after backup and search-to-JSON validation. Its SQL backup and original deployment files are under `/srv/aidefender/backups/report-mysql-retirement-20261213/`. The old data directory remains available for rollback. Further imports should publish verified JSON and catalog entries, then update the search index. The previous MySQL DDL is historical material. Website integration and a full-size import remain scheduled work.

The model file is 2104932768 bytes with SHA256 `626b4a6678b86442240e33df819e00132d3ba7dddfe1cdc4fbb18e0a9615c62d`. Its recorded official source is https://modelscope.cn/models/Qwen/Qwen2.5-3B-Instruct-GGUF . Existing project license review identifies Qwen Research License and research/evaluation use. Commercial use permission remains a separate prerequisite.

After retirement, all 10 indexed SHA256 identities and 24 JSON reports passed verification. The OpenSearch container still has the previously recorded health-probe HTTP 403 while authenticated sample searches succeed. Probe/administrative authorization repair requires its own maintenance step.

## Source records

`source_manifest.json` contains the existing account migrations, prototype DDL/importer, offline ATT&CK package and generated schema/mapping fingerprints. Account migration remains a later phase. The authoritative deployment receipt is in the workspace construction plan and continuity records. Runbooks were updated locally, with publication awaiting the website release stage.
