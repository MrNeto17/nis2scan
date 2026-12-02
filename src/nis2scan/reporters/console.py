from __future__ import annotations

from rich.console import Console
from rich.markup import escape

from nis2scan.models import Finding, Severity

_SEVERITY_STYLE = {
    Severity.critical: "bold white on red",
    Severity.high: "bold red",
    Severity.medium: "bold yellow",
    Severity.low: "bold cyan",
}

console = Console()


def print_findings(findings: list[Finding]) -> None:
    if not findings:
        console.print("[bold green]No findings.[/bold green]")
        return

    for finding in findings:
        style = _SEVERITY_STYLE[finding.severity]
        label = finding.severity.value.upper().ljust(8)
        console.print(
            f"[{style}]{label}[/{style}] "
            f"\\[Art. {finding.nis2.article}] {escape(finding.title)}  "
            f"[dim]{escape(finding.resource)}[/dim]     "
            f"{escape(str(finding.source_file))}:{finding.line}"
        )
