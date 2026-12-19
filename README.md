# OpenSOC Toolkit

**Small, local-first defensive tools for SOC analysts, cybersecurity learners, and lab maintainers.**

OpenSOC Toolkit helps analysts practice the path from raw evidence to a triage decision without a paid SIEM, external API keys, or proprietary client data. It is an early-stage Python project, inspired by hands-on SOC workflows.

## What works in v0.1.0

| Tool | Purpose |
|---|---|
| File integrity | SHA-256 snapshots and comparisons for created, deleted, and modified files |
| IOC enrichment | Exact IP, domain, and hash lookup against a user-provided local JSON reference |
| Log analyzer | Correlate normalized Windows failed/successful logons and review blocked firewall traffic |
| YARA scanner | Optional local scanning using your own trusted YARA rules |
| Detection rules | Example experimental Sigma rule and harmless YARA training signature |
| Investigation report | Standalone HTML summary with severity counts and evidence details |
| Learning lab | Synthetic events and an investigation walkthrough |

No network requests are made by the utilities. The core uses only the Python standard library. Findings are candidate signals, **not** confirmed threats.

## Quick start

Requires Python 3.10 or newer and Git.

```bash
git clone https://github.com/MayuriBarmade/OpenSOC-Toolkit.git
cd OpenSOC-Toolkit
python -m venv .venv
```

Activate the environment: `source .venv/bin/activate` (Linux/macOS) or `.venv\Scripts\Activate.ps1` (Windows PowerShell).

```bash
python -m pip install .
opensoc --help
opensoc logs examples/events.jsonl --out alerts.json
opensoc report alerts.json --out report.html
opensoc ioc 192.0.2.10 --dataset examples/indicators.json
```

Open `report.html` in a browser. The example produces three alerts: repeated authentication failures, a successful authentication after failures, and a blocked firewall event. All example identities and IP addresses are fictional or designated for documentation.

### File integrity monitoring

Create a folder named `lab` and put one harmless text file inside it. Run:

```bash
opensoc baseline lab --out baseline.json
```

Edit, create or delete a lab file, then compare:

```bash
opensoc check lab --baseline baseline.json
```

Keep the baseline protected and outside the monitored directory. Hashing reads files but never intentionally changes them. This is on-demand comparison, not a real-time EDR agent; it cannot detect changes restored between snapshots. Run only against a directory you own or are authorized to inspect.

### Optional YARA scanning

```bash
python -m pip install ".[yara]"
opensoc yara examples/test-marker.txt --rules detection_rules/yara/training_marker.yar
```

The expected rule is `OpenSOC_Training_Marker`, a harmless positive sample. A match is not a malware verdict. Use trusted rule files and quarantine workflows approved by your organization. The Sigma example is for porting to a compatible detection platform; the CLI does not execute Sigma rules.

## Input formats and investigation guide

- [Input schemas and limitations](docs/input-formats.md)
- [SOC learning lab](docs/lab.md)
- [Roadmap](docs/roadmap.md)
- [Changelog](CHANGELOG.md)

The `opensoc` tool reads local inputs and outputs JSON or HTML. Use a fresh output filename; existing evidence files are not overwritten. Commands return 0 on successful execution (including when no matches are found), 2 on invalid input or local I/O errors.

## Contributing

Contributions are welcome, including tests, documentation, accessibility improvements, new normalized log adapters, and carefully documented defensive rules. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Start by opening an issue describing the problem and a reproducible synthetic example.

```bash
python -m unittest discover -s tests -v
```

## Project status and security

This is an alpha toolkit for education and supplementary triage, not a production SIEM or enterprise protection product. Do not upload confidential logs, secrets, malware samples, or customer information. See [SECURITY.md](SECURITY.md).

Maintained by [Mayuri Barmade](https://github.com/MayuriBarmade). Licensed under the [MIT License](LICENSE).
