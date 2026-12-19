"""Offline smoke tests for locally built ARIA images. No host files or volumes."""
import os
import subprocess
import textwrap
import unittest


def run_in_image(component, script):
    namespace = os.getenv("ARIA_NAMESPACE", "kushalgupta05")
    tag = os.getenv("ARIA_TAG", "0.1.2")
    image = f"{namespace}/aria-{component}:{tag}"
    preamble = """
import os
from pathlib import Path
assert os.geteuid() != 0
assert os.access('/state', os.W_OK)
assert not list(Path('/state').iterdir())
assert not Path('/var/run/docker.sock').exists()
for file in Path('/app').rglob('*'):
    assert file.name != '.env', file
    assert file.suffix not in {'.db', '.pkl', '.csv', '.onnx', '.log', '.pem', '.key'}, file
"""
    subprocess.run(
        ["docker", "run", "--rm", "--pull=never", "--network=none", "-i", image, "python", "-"],
        input=preamble + textwrap.dedent(script), text=True, timeout=90, check=True,
    )


class ContainerTests(unittest.TestCase):
    def test_console(self):
        run_in_image("console", """
            import sys
            sys.path.insert(0, 'ML_Model')
            from demo import seed_demo
            from frontend_api import DIST, DB_PATH, health
            assert (DIST / 'index.html').is_file()
            assert (DIST / 'assets/licenses/dependencies.md').is_file()
            assert seed_demo(DB_PATH) == 4
            assert seed_demo(DB_PATH) == 0
            assert health()['alert_count'] == 4
        """)

    def test_classifier(self):
        run_in_image("classifier", """
            import json, sqlite3, subprocess, sys, time
            import joblib
            from sklearn.dummy import DummyClassifier
            sys.path.insert(0, 'ML_Model')
            from telemetry_schema import FEATURE_KEYS
            from frontend_db_setup import QUEUE_DB_PATH
            from aria_classifier_feed import stream_command
            assert stream_command()[:2] == ['docker', 'exec']
            sample = dict.fromkeys(FEATURE_KEYS, 1)
            model = DummyClassifier(strategy='constant', constant=1).fit([list(sample.values())], [1])
            joblib.dump(model, '/tmp/model.pkl')
            archive = Path('/tmp/archives.json')
            archive.touch()
            os.environ.update(ARIA_MODEL_PATH='/tmp/model.pkl', ARIA_WAZUH_ARCHIVE=str(archive))
            assert stream_command()[0] == 'tail'
            process = subprocess.Popen([sys.executable, 'ML_Model/aria_classifier_feed.py'])
            try:
                for _ in range(40):
                    assert process.poll() is None
                    with archive.open('a') as writer:
                        print(json.dumps({'data': sample, 'agent': {'name': 'fixture'}}), file=writer)
                    time.sleep(0.5)
                    if QUEUE_DB_PATH.exists():
                        with sqlite3.connect(QUEUE_DB_PATH) as db:
                            rows = db.execute('SELECT agent_name, prediction_class FROM raw_alerts_queue').fetchall()
                        if rows:
                            assert rows == [('fixture', 1)]
                            break
                else:
                    raise AssertionError('Classifier did not queue the synthetic event')
            finally:
                process.terminate()
                process.wait(timeout=10)
        """)

    def test_worker(self):
        run_in_image("worker", """
            import onnxruntime, tokenizers, huggingface_hub
            from aria_rag_consumer import init_db
            from src.ingestion.loader import DocumentLoader
            from src.vector_store.chroma_store import ChromaStore
            from src.llm import OllamaClient
            from src.prompting.prompt_builder import PromptBuilder
            from unittest.mock import patch
            os.environ['ARIA_OLLAMA_NUM_CTX'] = '8192'
            client = OllamaClient('test')
            with patch.object(client.client, 'generate', return_value={'response': '{}'}) as generate:
                client.generate('Example alert')
                assert generate.call_args.kwargs['options'] == {'num_ctx': 8192}
            assert os.environ['ARIA_BGE_BACKEND'] == 'onnx'
            init_db()
            assert len(DocumentLoader().load_documents()) == 2
            assert ChromaStore().count() == 0
            PromptBuilder()
        """)


if __name__ == "__main__":
    unittest.main()
