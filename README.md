# ARIA

**Automated Retrieval and Investigation Agent for Host Telemetry and SOC Triage**

[![Verify ARIA](https://github.com/KushalGupta05/ARIA/actions/workflows/ci.yml/badge.svg)](https://github.com/KushalGupta05/ARIA/actions/workflows/ci.yml)

ARIA helps a security analyst decide what to do with a Windows host alert. It brings the triggering counters, running processes, network connections and supporting references into one case. The analyst can inspect the evidence, escalate the case or record why it was closed.

[Try the Docker demo](#try-the-console) · [Run the full live setup](#run-the-full-live-setup) · [Docker Hub images](#docker-hub-images) · [Run from source](#run-from-source)

![ARIA investigation screen showing a synthetic build-worker case, its thread count, running processes, and analyst actions](docs/images/triage.png)

*In this synthetic case, a build worker reached 1,480 threads during a release. The open question is whether the scheduled job explains the spike.*

## Try the console

The demo has four synthetic cases with prewritten investigations. You only need Docker running in Linux container mode. No repository checkout, Wazuh installation, model download or API key is required.

```sh
docker run --rm -p 127.0.0.1:8000:8000 -v aria-demo:/state kushalgupta05/aria-console:0.1.2
```

Open [the analyst console](http://127.0.0.1:8000), select **Open analyst console**, then [review a demo alert](#review-a-demo-alert). Press Ctrl+C to stop. The `aria-demo` volume keeps your changes between runs.

If you already cloned the repository, you can use [Compose](compose.yaml) instead. This starts the demo in the background with its own persistent volume.

```sh
docker compose up -d --no-build --wait
```

Stop the Compose demo with `docker compose down`. Stop either demo before starting the live setup on the same port.

## Docker Hub images

The Compose files pin version `0.1.2`. All three repositories also publish `latest`. The tested platform is Linux x86-64 on Docker Desktop for Windows.

| Image on Docker Hub | Role | Used by |
| --- | --- | --- |
| [kushalgupta05/aria-console](https://hub.docker.com/r/kushalgupta05/aria-console) | Serves the React analyst console and FastAPI from one container | Demo and live |
| [kushalgupta05/aria-classifier](https://hub.docker.com/r/kushalgupta05/aria-classifier) | Reads new Wazuh archive records and queues flagged windows using your trained Random Forest | Live |
| [kushalgupta05/aria-worker](https://hub.docker.com/r/kushalgupta05/aria-worker) | Retrieves and reranks references, requests an investigation from Ollama and saves the case | Live |

## Run the full live setup

The [live Compose project](compose.live.yaml) runs the three ARIA services alongside an existing Wazuh single-node stack. It reads the Wazuh archive through a read-only mount. Live cases and demo cases use separate volumes. The console has no authentication, so keep port 8000 bound to loopback.

### 1. Prepare the Windows endpoint

Clone ARIA and run the following steps from the repository root in PowerShell.

```powershell
git clone https://github.com/KushalGupta05/ARIA.git
cd ARIA
```

- **Wazuh** — Use Docker Desktop with Compose volume subpath support. The defaults are manager `single-node-wazuh.manager-1` and volume `single-node_wazuh_logs`. Enable `<logall_json>yes</logall_json>` in the manager's persistent configuration and restart the manager. Archiving retains all incoming events, so monitor disk use.
- **Windows agent** — Keep the Wazuh agent running on the endpoint. [Configure it to read](docs/classifier.md#connect-an-existing-wazuh-lab) `C:\wazuh_telemetry\aria_metrics.json` in JSON format. The launcher starts the Windows collector when you pass `-Collect`.
- **Classifier** — [Train the model](docs/classifier.md#reproduce-the-benchmark) to create `var/live/aria_rf_model.pkl`, or set `$env:ARIA_MODEL_FILE` to the absolute path of your own trusted model. The public images exclude the dataset and trained model.
- **Ollama** — Start Ollama on the host. The commands below use `qwen3:4b-instruct`. You can also [run Ollama in Compose](docs/docker.md#optional-ollama-container).

### 2. Start Wazuh and ARIA

Replace the example path with your existing Wazuh Compose file. Omit `-WazuhCompose` if the manager is already running. Stop any standalone ARIA classifier and worker first.

```powershell
ollama pull qwen3:4b-instruct
docker compose -f compose.live.yaml pull
.\scripts\Start-Aria.ps1 -WazuhCompose 'C:\path\to\wazuh-docker\single-node\docker-compose.yml' -Collect
```

The [launcher](scripts/Start-Aria.ps1) starts Wazuh without recreating its containers, checks the archive and starts ARIA. The first worker startup downloads two BGE models and indexes two example references. For an existing private index and cached models, see [Reuse private models and references](docs/docker.md#reuse-private-models-and-references).

If Wazuh, Ollama and the Windows collector are already running, you can start just the ARIA services with `docker compose -f compose.live.yaml up -d --no-build --wait`.

### 3. Verify and stop

In a second PowerShell window, run these checks from the ARIA directory.

```powershell
docker compose -f compose.live.yaml ps
docker compose -f compose.live.yaml logs --tail 20 worker
Invoke-RestMethod http://127.0.0.1:8000/api/health
```

Wait for `Listening for new anomalous alerts` in the worker logs, then open [the live console](http://127.0.0.1:8000). The classifier follows new records only. A healthy setup can show zero cases until a record is flagged. Review validation warnings before acting on generated reports.

Press Ctrl+C in the collector terminal, then run `.\scripts\Stop-Aria.ps1` to stop ARIA. Wazuh, Ollama and the live data remain in place. See the [Docker guide](docs/docker.md) for custom volumes, model paths, offline setup and build instructions.

## Run from source

The source demo runs on Windows, macOS or Linux with Python 3.12 or 3.14 and Node.js 22.12+ or 24. It uses a small technique catalog and a local SQLite database.

```sh
git clone https://github.com/KushalGupta05/ARIA.git
cd ARIA
python -m venv .venv
```

Activate the environment with `.\.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` on macOS and Linux. In the same terminal run

```sh
python -m pip install -r requirements.txt
npm ci --prefix ARIA-Frontend
npm run build --prefix ARIA-Frontend
python ML_Model/demo.py
```

Open [the local console](http://127.0.0.1:8000) and select **Open analyst console**. The [API reference](http://127.0.0.1:8000/docs) runs on the same server. Stop the server with Ctrl+C. The source demo stores state in `var/demo/`. To start another casebook, run `python ML_Model/demo.py --state-dir var/second-demo`.

## Review a demo alert

1. Select **Alerts** to open the newest case, **ARIA-4**. Compare the build worker's process ID and working set with the raw telemetry.
2. Check an investigation step, then refresh. The case retains the reviewer and verification time. Select **Resolve Alert**, choose **Benign** and add a reason.
3. Open **Dashboard → Resolved History** to find the case. Open **Analytics** to see the updated counts.

**Settings** controls the recommended action for each score. For example, ARIA-4 scores 83. It recommends escalation with the default threshold of 80. Setting Monitor to 90 and Escalate to 95 changes the recommendation to **Low priority** in the case and its printed report. The original analysis and the analyst’s disposition remain available in the case record.

**Threat Intel** counts an alert once per explicitly mapped technique. A separate reference count shows how many alerts retrieved a document mentioning that technique. The observed-only filter uses explicit mappings.

## How an alert reaches the analyst

```mermaid
flowchart TD
    A["Windows host counters"] --> B["Wazuh JSON archive"]
    B --> C["15-counter Random Forest"]
    C -->|"Flagged window"| D[("SQLite alert queue")]
    D --> E["Investigation worker"]
    K["Parsed intelligence sources"] --> V["BGE embeddings and Chroma"]
    V -->|"Retrieved and reranked references"| E
    G["Ollama or Gemini"] -->|"Draft narrative"| E
    E --> S[("SQLite case store")]
    F["Synthetic demo cases"] --> S
    S --> H["FastAPI and React console"]
    H -->|"Disposition and reason"| S
```

The research pipeline uses a Random Forest for classification and a separate rule-based score for priority. Retrieval supplies references for an investigation narrative. Each demo case already contains its narrative, so the quickstart exercises the analyst workflow without running inference.

## Explore the project

| Area | What to look for |
| --- | --- |
| [Analyst console](ARIA-Frontend/src/pages) | Case queue, process and socket evidence, threat-intelligence search, dispositions and print-ready reports |
| [Analyst API](ML_Model/frontend_api.py) | SQLite-backed alert, settings, analytics and technique endpoints |
| [Classifier and evaluation](docs/classifier.md) | Rebuild the Windows model, inspect the split and per-class results, and connect the collector |
| [Retrieval and generation](ML_Model/RAG_Pipeline/README.md) | Index documents, choose a model provider and run the investigation worker |
| [Synthetic casebook](examples/cases.json) | Inspect the four cases behind the walkthrough |
| [Development checks](CONTRIBUTING.md) | Run the API tests and the browser test used by CI |

## Research result

The included training recipe achieved **0.9864 macro F1 on 4,223 held-out TON_IoT Windows 10 rows**. Scanning recall was 0.8222, and the MITM test slice contained only three examples. These results describe this dataset split. Detection performance on independently labeled live hosts remains unmeasured. [Method, dataset fingerprint and class results](docs/classifier.md)

## Authors

Kushal Gupta and Krish Choudhari developed ARIA as a B.Tech. Information Technology project. This edition brings together the project workspace, including work from the original console and retrieval repositories. [Console repository](https://github.com/Krish8321/ARIA-Frontend) · [Retrieval repository](https://github.com/Krish8321/RAG-pipeline-src-code) · [Citation metadata](CITATION.cff)

## License

ARIA’s original source code, documentation and synthetic examples are available under the MIT License. You can use, modify and redistribute them, including commercially, while retaining the copyright and license notice. [MIT License](LICENSE)

Third-party software, fonts, ATT&CK material, models and datasets have their own terms. The source release includes the classifier training recipe and a runnable synthetic demo. Obtain research data and model weights from their publishers when running the live pipeline. [Third-party notices and dataset citations](THIRD_PARTY_NOTICES.md)
