# Contributing

Welcome! We aim to make defensive SOC learning approachable and reproducible.

1. Check the issue tracker for an existing issue, or open one describing the specific problem.
2. Fork the repository and create a topic branch.
3. Set up Python 3.10+ and run `python -m pip install -e .`.
4. Add tests and documentation for any behavioral changes. Run `python -m unittest discover -s tests -v`.
5. Open a pull request with a clear description, steps to reproduce, expected output, and known limitations.

## Good first contributions

- Add benign and suspicious synthetic events with expected alert outcomes.
- Improve Windows or Linux setup instructions.
- Add IPv6 indicator test cases.
- Improve accessible HTML report formatting.
- Propose additional defensive rules with test fixtures and false-positive guidance.
- Propose adapters for normalized Linux and cloud audit logs.

Keep dependencies minimal. Do not commit credentials, real customer data, malware binaries, sensitive indicators, or proprietary detection logic. Use reserved documentation IPs and example domains, and never submit fabricated usage or contribution metrics. Contributions must be your own work or compatible with the project's MIT license.

Maintainers will evaluate correctness, safety, reproducibility, and usefulness; submitting a PR does not guarantee merge. Reviewers should be respectful and explain requested changes.
