# Roadmap

Rule of thumb: every phase ends with something **demoable** — a command that runs and produces visible output. No phase longer than ~2 weekends.

## Phase 0 — Skeleton (weekend 1)
**Goal: `nis2scan scan ./examples` runs end-to-end with 3 hardcoded-ish checks.**

- [ ] Repo scaffolding: `pyproject.toml`, `src/nis2scan/`, CLI with `typer`
- [ ] Check schema (pydantic model) + YAML loader
- [ ] Terraform parser via `python-hcl2` → normalized resource list
- [ ] Naive check engine: match resource type + attribute conditions
- [ ] 3 first checks (TLS on exposed ports, wildcard IAM, public S3/storage)
- [ ] Console output with severity colors (`rich`)
- [ ] `examples/vulnerable-infra/` — intentionally bad Terraform to demo against
- [ ] CI: lint (ruff) + pytest on every push
- **Demo:** screenshot of console findings → temporary README image

## Phase 1 — Gap report (weekends 2–3)
**Goal: the artifact that sells the project — HTML report by NIS2 area.**

- [ ] HTML report via Jinja2 template: findings grouped by Article 21(2) area, severity summary chart, remediation per finding
- [ ] `--format json` output
- [ ] Expand to ~15 checks across ≥5 NIS2 areas
- [ ] `nis2scan checks list` command
- [ ] Replace README TODO with report screenshot
- **Demo:** the HTML report. This is the recruiter-facing money shot.

## Phase 2 — Ansible + CI integration (weekends 4–5)
**Goal: second data source + the tool eating its own dog food.**

- [ ] Ansible playbook parser (YAML → normalized tasks)
- [ ] ~10 Ansible-focused checks (log retention, SSH hardening, package update policy, secrets in plaintext vars)
- [ ] `--fail-on <severity>` exit-code behavior
- [ ] Publish a reusable GitHub Action (`action.yml`) that runs the scan in CI
- [ ] Use it in this repo's own CI against `examples/`
- **Demo:** a failing PR check on the examples repo, screenshot in docs.

## Phase 3 — Polish & publish (weekend 6)
**Goal: looks like a product, not a course project.**

- [ ] `pip install nis2scan` — publish to PyPI
- [ ] Docs: architecture diagram in README, `docs/` with check-writing guide
- [ ] 25–30 checks total, coverage table in README updated honestly
- [ ] Tag v0.1.0, write release notes
- [ ] Optional: short demo GIF (terminal + report)

## Later / maybe (don't start before v0.1.0 ships)
- Kubernetes manifests as a target (network policies, pod security)
- GitHub Actions workflow scanning (unpinned actions, excessive permissions)
- PDF export of the gap report
- [x] Config file (`.nis2scan.yml`) for suppressions and severity overrides
- Mapping table NIS2 ↔ ISO 27001 controls (huge consulting value)

## Anti-goals
- No web UI before v1. The HTML report is the UI.
- No support for every cloud provider. AWS-flavored Terraform first; genericize later.
- No "AI-powered" anything in v0.x. The value is the NIS2 mapping, not buzzwords.
