# nis2scan

**Compliance-as-code for the NIS2 Directive.** Scan your infrastructure code (Terraform, Ansible) and CI/CD pipelines, and get a gap report mapped to concrete NIS2 requirements — per article, with severity and remediation guidance.

> ⚠️ Work in progress. See [ROADMAP.md](ROADMAP.md) for current status.

<!-- TODO: add screenshot of the HTML gap report here as soon as Phase 1 renders one -->

## Why

The NIS2 Directive (EU 2022/2555) extends cybersecurity obligations to thousands of "essential" and "important" entities across the EU. Most mid-sized organizations are tackling compliance with spreadsheets and consultants. Meanwhile, much of the evidence auditors ask for — logging, access control, encryption in transit, vulnerability management — already lives in infrastructure code.

`nis2scan` reads that code and answers a simple question: **where does your infrastructure fall short of NIS2, and what do you fix first?**

Existing compliance-as-code tools map findings to CIS, SOC 2, or PCI-DSS. NIS2 mapping is the gap this project fills.

## What it does

```
$ nis2scan scan ./infra --report report.html

  nis2scan v0.1.0 — scanning ./infra

  ✔ Parsed 14 Terraform files, 3 Ansible playbooks
  ✖ 7 findings across 4 NIS2 requirement areas

  CRITICAL  [Art. 21(2)(d)] TLS not enforced on log shipping endpoint     infra/logging.tf:42
  HIGH      [Art. 21(2)(i)] IAM policy allows wildcard actions            infra/iam.tf:17
  HIGH      [Art. 21(2)(b)] No log retention policy configured            playbooks/syslog.yml:8
  ...

  Gap report written to report.html
```

Each check is declarative YAML: a detection rule, the NIS2 article it maps to, severity, and remediation guidance. The scan output is a human-readable HTML gap report you could hand to management — organized by NIS2 requirement area, not by file.

## NIS2 coverage

Checks map to the cybersecurity risk-management measures in **Article 21(2)** of the Directive:

| Area | Article | Status |
|---|---|---|
| Incident handling | 21(2)(b) | 🚧 |
| Backup & recovery, crisis management | 21(2)(c) | 🚧 |
| Supply chain security | 21(2)(d) | 🚧 |
| Security in acquisition, development & maintenance (incl. vulnerability handling) | 21(2)(e) | 🚧 |
| Policies to assess effectiveness of measures | 21(2)(f) | planned |
| Cyber hygiene & training | 21(2)(g) | planned |
| Cryptography & encryption | 21(2)(h) | 🚧 |
| Access control & asset management | 21(2)(i) | 🚧 |
| MFA & secured communications | 21(2)(j) | 🚧 |

## Install & usage

```bash
pip install nis2scan        # (planned — for now: pip install -e .)

nis2scan scan <path>                     # scan a directory
nis2scan scan <path> --report out.html   # write HTML gap report
nis2scan scan <path> --format json       # machine-readable output
nis2scan checks list                     # list all checks and their NIS2 mapping
```

Exit code is non-zero when findings at or above the configured severity threshold exist — so it drops straight into CI:

```yaml
# .github/workflows/compliance.yml
- name: NIS2 compliance scan
  run: nis2scan scan ./infra --fail-on high
```

## Writing checks

Checks live in `checks/` as YAML. Example:

```yaml
id: TLS-001
title: Log shipping must use TLS
nis2:
  article: "21(2)(h)"
  area: "Cryptography and encryption"
severity: critical
targets: [terraform]
detect:
  resource: "aws_instance|docker_container"
  condition: "port 514 exposed without tls wrapper"
remediation: >
  Configure syslog forwarding over TLS (RFC 5425, port 6514) and disable
  plaintext syslog listeners. See docs/remediation/tls-syslog.md.
```

## Disclaimer

`nis2scan` supports compliance work; it does not certify compliance. NIS2 obligations depend on national transposition and organizational measures beyond infrastructure code. Use the gap report as an engineering input, not a legal assessment.

## License

MIT
