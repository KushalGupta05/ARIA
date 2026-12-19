# ARIA with Docker Compose

Use the **demo** to try four synthetic cases. Use **live** to process new records from an existing Wazuh manager. Both serve the React console and FastAPI at [127.0.0.1:8000](http://127.0.0.1:8000). This single-analyst application has no authentication. Keep the published port on loopback.

## Demo

From the ARIA root with Docker Desktop in Linux container mode, run the following command.

```sh
docker compose up -d --no-build --wait
```

Stop with `docker compose down`. Cases persist in the demo volume. To run both projects at once, use a different port for one of them by setting `ARIA_PORT` in that shell.

## Live prerequisites

1. Use an existing Wazuh single-node installation. The tested setup uses Wazuh 4.8.2, Docker Desktop on Windows, Linux x86-64 containers, and Compose with volume subpath support. ARIA reuses the [external volume](https://docs.docker.com/reference/compose-file/volumes/#external) named `single-node_wazuh_logs`. Stop the standalone ARIA classifier and worker before switching to Compose.
2. Keep the Wazuh agent and PowerShell collector on the Windows endpoint so they can read Windows counters. Configure the agent to read `C:\wazuh_telemetry\aria_metrics.json` as JSON. See [Connect an existing Wazuh lab](classifier.md#connect-an-existing-wazuh-lab).
3. Set `<logall_json>yes</logall_json>` under the manager's `<global>` configuration and restart the manager. If using a bind mount, edit the persistent source. Verify `/var/ossec/logs/archives/archives.json` exists. [Wazuh archiving](https://documentation.wazuh.com/4.14/user-manual/manager/event-logging.html) stores events across monitored endpoints, including events that trigger no alert. Plan retention and monitor disk usage.
4. [Train the Windows classifier](classifier.md#reproduce-the-benchmark) or set `ARIA_MODEL_FILE` to your own trusted model. The default is `var/live/aria_rf_model.pkl`. Only use trusted model files and Chroma snapshots. Deserialization can execute code.
5. Start Ollama on your host and run `ollama pull qwen3:4b-instruct` if needed. To use another installed model, set `OLLAMA_MODEL`. Docker Desktop reaches the host via `http://host.docker.internal:11434`. Override with `ARIA_OLLAMA_HOST` for a different local service. The worker sends case context to this address.

The worker requests an [Ollama context window](https://docs.ollama.com/context-length) of 8,192 tokens to fit telemetry, retrieved references and the output. Adjust `ARIA_OLLAMA_NUM_CTX` if necessary. Larger windows require more memory. Check generation and validation warnings before relying on a report.

## Start the live stack

Run in PowerShell from the ARIA directory. Replace the example Wazuh path with the Compose file used by your installation.

```powershell
.\scripts\Start-Aria.ps1 -WazuhCompose 'C:\path\to\wazuh-docker\single-node\docker-compose.yml' -Collect
```

The launcher starts Wazuh without recreating its containers, checks the archive, and starts the `aria-live` project. Omit `-WazuhCompose` for an already running manager. Use `-Build` to build images from source. Use `-Collect` only on the endpoint you want to monitor. Ctrl+C stops a collector started in that terminal.

If Wazuh and the collector are already running, the equivalent ARIA-only commands are

```sh
docker compose -f compose.live.yaml up -d --no-build --wait
docker compose -f compose.live.yaml ps
docker compose -f compose.live.yaml logs --tail 20 worker
```

The classifier follows new lines only. A healthy console may have zero cases when all predictions are normal. Check [API health](http://127.0.0.1:8000/api/health) and wait for the worker to log `Listening for new anomalous alerts`. The first run downloads two BGE ONNX models and indexes the two example references. Review logs locally because they can contain host details.

| Image | What it runs | Runtime data |
| --- | --- | --- |
| [aria-console](https://hub.docker.com/r/kushalgupta05/aria-console) | React assets and FastAPI | Separate demo and live SQLite volumes |
| [aria-classifier](https://hub.docker.com/r/kushalgupta05/aria-classifier) | Windows Random Forest inference | Read-only model and archive mounts, writable live queue |
| [aria-worker](https://hub.docker.com/r/kushalgupta05/aria-worker) | Retrieval, reranking and case generation | Chroma index, BGE cache and shared live case store |

The classifier uses the archive subdirectory only, has networking disabled and needs no Docker socket. If your manager differs, set `ARIA_WAZUH_CONTAINER` for the launcher, `WAZUH_LOG_VOLUME` for Compose and `WAZUH_LOG_GID` to the archive's numeric group ID. The launcher detects the group automatically. Run only one worker per live SQLite queue.

## Reuse private models and references

Pass `-CachedModels` to use the two existing Hugging Face model directories under your Windows profile, mounted read-only with downloads disabled. Set `ARIA_HF_CACHE` to override the cache root. Both pinned ONNX snapshots and their tokenizers must be present.

Pass `-KnowledgeDir` with a trusted, inactive RAG data directory containing `raw/parsed_mitre_data.json` and `chroma_db/chroma.sqlite3`. The worker copies the snapshot once into a private Docker volume. Use a new `ARIA_INDEX_VERSION` when switching snapshots. The index should use the `aria_knowledge_base` collection and 768-dimensional BGE vectors.

```powershell
.\scripts\Start-Aria.ps1 -CachedModels -KnowledgeDir 'C:\path\to\RAG_Pipeline\data' -Collect
```

For Compose directly, add `-f compose.cached.yaml` for the local BGE cache and `-f compose.knowledge.yaml` with `ARIA_KNOWLEDGE_DIR` set for the snapshot. Use the same options on subsequent starts.

## Optional Ollama container

For a machine without host Ollama, the [official Ollama container](https://docs.ollama.com/docker) can run on the internal Compose network. These commands download an additional image and model. Set `OLLAMA_TAG` to select an image version.

```sh
docker compose -f compose.live.yaml -f compose.ollama.yaml up -d ollama
docker compose -f compose.live.yaml -f compose.ollama.yaml exec ollama ollama pull qwen3:4b-instruct
docker compose -f compose.live.yaml -f compose.ollama.yaml up -d --no-build
```

## Stop and rebuild

On Windows, run `.\scripts\Stop-Aria.ps1` to stop the three ARIA containers and any standalone PowerShell collector launched with this checkout's full script path. Use Ctrl+C for a foreground collector. The stop script leaves the Wazuh project, Ollama, and the live volumes intact.

To remove the ARIA containers, run `docker compose -f compose.live.yaml down`. Include any additional Compose files used at startup. If you enabled JSON archiving just for testing, restore the prior setting and restart the manager. Stopping ARIA alone leaves Wazuh logging enabled.

To build from source, validate the images and publish a new version with Docker Desktop signed in, set your namespace and a fresh version first. This example uses PowerShell. The last command uploads all three images.

```powershell
$env:ARIA_NAMESPACE = 'your-docker-id'
$env:ARIA_TAG = 'your-version'
docker compose -f compose.live.yaml build
python tests/test_containers.py -v
docker compose -f compose.live.yaml push
```

The build context allows only application source, examples, dependencies and notices. Never publish a snapshot of a running container. The Windows agent, Wazuh images, datasets, trained models, private references, databases and provider credentials stay outside the ARIA images. See [third-party notices](../THIRD_PARTY_NOTICES.md).
