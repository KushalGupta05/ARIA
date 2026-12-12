# Third-party notices

Kushal Gupta and Krish Choudhari license ARIA’s original code, documentation and synthetic examples under the [MIT License](LICENSE). The following materials have their own licenses or terms.

## Analyst console

The React console uses React, React DOM, React Router and Lucide. Lucide uses the ISC License and includes Feather designs by Cole Bemis under MIT. Inter and JetBrains Mono are distributed through Fontsource under the SIL Open Font License 1.1. [Pinned frontend packages](ARIA-Frontend/package-lock.json) · [Lucide license](https://lucide.dev/license) · [Feather notice](licenses/Feather.txt)

A production build places ARIA’s license, the bundled JavaScript dependency notices and both font licenses in `ARIA-Frontend/dist/assets/licenses/`. Keep this directory with the built console. Python dependencies are installed separately. [Console API requirements](requirements.txt) · [Classifier requirements](ML_Model/requirements-ml.txt) · [Investigation worker lockfile](ML_Model/RAG_Pipeline/uv.lock)

## MITRE ATT&CK

The sample catalog uses MITRE ATT&CK® identifiers and technique names. The descriptions in the two example records were written for ARIA. The MITRE Corporation owns the ATT&CK trademark. Retain the supplied MITRE copyright designation, license and disclaimers when redistributing the ATT&CK material. [Sample records](examples/techniques.json) · [Included MITRE notice](licenses/MITRE-ATTACK.txt) · [Upstream license](https://github.com/mitre-attack/attack-stix-data/blob/a8db2f52eb933c9c99060c123e088b3326d3a607/LICENSE.txt)

## TON_IoT training data

The Windows classifier benchmark uses the TON_IoT dataset from UNSW Canberra. The source release contains the training recipe and benchmark results. Obtain the CSV from UNSW and train the model locally. UNSW grants use for academic research and directs commercial users to contact the dataset author, Dr Nour Moustafa. Confirm redistribution terms with the publisher before sharing a trained classifier. [Dataset and terms](https://research.unsw.edu.au/projects/toniot-datasets) · [Training instructions and dataset checksum](docs/classifier.md)

UNSW requests citations to the following eight publications when using the dataset.

1. N. Moustafa (2021). *A new distributed architecture for evaluating AI-based security systems at the edge: Network TON_IoT datasets*. Sustainable Cities and Society, 102994. [Publisher record](https://doi.org/10.1016/j.scs.2021.102994)
2. T. M. Booij et al. (2021, online publication). *ToN_IoT: The Role of Heterogeneity and the Need for Standardization of Features and Attack Types in IoT Network Intrusion Data Sets*. IEEE Internet of Things Journal. [Publisher record](https://doi.org/10.1109/JIOT.2021.3085194)
3. A. Alsaedi et al. (2020). *TON_IoT Telemetry Dataset: A New Generation Dataset of IoT and IIoT for Data-Driven Intrusion Detection Systems*. IEEE Access, 8, 165130–165150. [Publisher record](https://doi.org/10.1109/ACCESS.2020.3022862)
4. N. Moustafa, M. Keshk, E. Debie and H. Janicke (2020). *Federated TON_IoT Windows Datasets for Evaluating AI-Based Security Applications*. IEEE TrustCom, 848–855. [Publisher record](https://doi.org/10.1109/TrustCom50675.2020.00114)
5. N. Moustafa, M. Ahmed and S. Ahmed (2020). *Data Analytics-Enabled Intrusion Detection: Evaluations of ToN_IoT Linux Datasets*. IEEE TrustCom, 727–735. [Publisher record](https://doi.org/10.1109/TrustCom50675.2020.00100)
6. N. Moustafa (2019). *New Generations of Internet of Things Datasets for Cybersecurity Applications based Machine Learning: TON_IoT Datasets*. eResearch Australasia. [Conference paper](https://conference.eresearch.edu.au/wp-content/uploads/2019/08/2019_eResearch_59_New-Generations-of-Internet-of-Things-Datasets-for-Cybersecurity.pdf)
7. N. Moustafa (2019). *A Systemic IoT-Fog-Cloud Architecture for Big-Data Analytics and Cyber Security Systems: A Review of Fog Computing*. [arXiv:1906.01055](https://arxiv.org/abs/1906.01055)
8. J. Ashraf et al. (2021). *IoTBoT-IDS: A Novel Statistical Learning-enabled Botnet Detection Framework for Protecting Networks of Smart Cities*. Sustainable Cities and Society, 103041. [Publisher record](https://doi.org/10.1016/j.scs.2021.103041)

## Optional model downloads and services

| Component | Use in ARIA | Upstream terms |
| --- | --- | --- |
| BAAI BGE base English v1.5 | Embeds reference documents and queries | MIT. [Model card](https://huggingface.co/BAAI/bge-base-en-v1.5) |
| BAAI BGE reranker base | Reranks retrieved documents | MIT. [Model card](https://huggingface.co/BAAI/bge-reranker-base) |
| Qwen3-8B | Default local generation model, selected as `qwen3:8b` in Ollama | Apache-2.0. [Model card](https://huggingface.co/Qwen/Qwen3-8B) |
| Gemini API | Optional hosted generation provider | [Google’s API terms](https://ai.google.dev/gemini-api/terms) |

The synthetic demo runs without model downloads or a hosted provider. For live use, the worker loads the selected models separately. Each substitute model carries its publisher’s terms. [Worker setup](ML_Model/RAG_Pipeline/README.md)

## Other intelligence sources

The offline parsers accept user-supplied CAPEC, CISA KEV, NVD, Sigma and incident-response playbook files. Redistribution of imported text, rules or documents is subject to their source terms, including any rule-specific notice. [CAPEC terms](https://capec.mitre.org/about/termsofuse.html) · [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [NVD developer guidance](https://nvd.nist.gov/developers/start-here) · [SigmaHQ licensing](https://github.com/SigmaHQ/sigma/blob/master/LICENSE)
