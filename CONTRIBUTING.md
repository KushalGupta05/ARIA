# Working on ARIA

Use the root README to create a Python environment and build the React console. For frontend changes, run `python ML_Model/demo.py` in one terminal and `npm run dev --prefix ARIA-Frontend` in a second. Vite proxies `/api` to the local API on port 8000. [Project quickstart](README.md#try-the-console)

ARIA accepts original contributions under the MIT License. For third-party material, confirm its license permits redistribution, identify its source and retain the required notices. [Project license](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)

## Run the repository checks

From the repository root and with the virtual environment active, run

```sh
python -m pip install -r tests/requirements.txt
python tests/test_api.py -v
python tests/test_worker_policy.py -v
npm ci --prefix ARIA-Frontend
npm run build --prefix ARIA-Frontend
python -m playwright install chromium
python tests/test_browser.py -v
```

The API tests cover first-open attribution, concurrent checklist updates, mapped and referenced techniques, saved policy thresholds and case resolution. The worker test supplies a model response and checks the recommendation in both generation paths. The browser test exercises these settings, checklist persistence, the printed report and case resolution against a temporary SQLite database. On Linux, Playwright can install its system dependencies with `python -m playwright install --with-deps chromium`. [CI workflow](.github/workflows/ci.yml)

## Report a problem

Include the command or console action, the expected result and the observed result. For UI issues, identify the browser and demo case involved. Use the synthetic casebook for screenshots and reproduction steps. [Example cases](examples/cases.json)
