from pathlib import Path

from nis2scan.models import ParseIssue
from nis2scan.parsers.ansible import parse_directory, parse_file


def test_parses_task_module_name_attributes_and_line(tmp_path: Path) -> None:
    playbook = tmp_path / "site.yml"
    playbook.write_text(
        "- hosts: all\n"
        "  tasks:\n"
        "    - name: Allow root login\n"
        "      lineinfile:\n"
        "        path: /etc/ssh/sshd_config\n"
        '        line: "PermitRootLogin yes"\n'
    )

    resources = parse_file(playbook)

    assert len(resources) == 1
    resource = resources[0]
    assert resource.type == "lineinfile"
    assert resource.name == "Allow root login"
    assert resource.attributes["path"] == "/etc/ssh/sshd_config"
    assert resource.attributes["line"] == "PermitRootLogin yes"
    assert resource.source_file == playbook
    assert resource.line == 3
    assert resource.source == "ansible"


def test_multiple_tasks_get_distinct_line_numbers(tmp_path: Path) -> None:
    playbook = tmp_path / "site.yml"
    playbook.write_text(
        "- hosts: all\n"
        "  tasks:\n"
        "    - name: First task\n"
        "      apt:\n"
        "        name: nginx\n"
        "\n"
        "    - name: Second task\n"
        "      service:\n"
        "        name: rsyslog\n"
        "        state: stopped\n"
    )

    resources = parse_file(playbook)

    assert [r.line for r in resources] == [3, 7]
    assert [r.type for r in resources] == ["apt", "service"]


def test_fully_qualified_module_name_is_normalized(tmp_path: Path) -> None:
    playbook = tmp_path / "site.yml"
    playbook.write_text(
        "- hosts: all\n"
        "  tasks:\n"
        "    - name: t\n"
        "      ansible.builtin.service:\n"
        "        name: rsyslog\n"
    )

    resources = parse_file(playbook)

    assert resources[0].type == "service"


def test_non_playbook_yaml_is_skipped_without_error(tmp_path: Path) -> None:
    not_a_playbook = tmp_path / "docker-compose.yml"
    not_a_playbook.write_text("version: '3'\nservices:\n  web:\n    image: nginx\n")

    assert parse_file(not_a_playbook) == []


def test_task_end_line_is_recorded(tmp_path: Path) -> None:
    playbook = tmp_path / "site.yml"
    playbook.write_text(
        "- hosts: all\n"
        "  tasks:\n"
        "    - name: First\n"
        "      apt:\n"
        "        name: nginx\n"
        "\n"
        "    - name: Second\n"
        "      service:\n"
        "        name: rsyslog\n"
    )

    first, second = parse_file(playbook)

    assert (first.line, first.end_line) == (3, 5)
    assert (second.line, second.end_line) == (7, 9)
    assert "__end_line__" not in first.attributes


def test_invalid_yaml_is_reported_and_skipped(tmp_path: Path) -> None:
    (tmp_path / "broken.yml").write_text("- hosts: all\n  tasks: [\n")
    (tmp_path / "ok.yml").write_text(
        "- hosts: all\n  tasks:\n    - name: t\n      service:\n        name: rsyslog\n"
    )
    errors: list[ParseIssue] = []

    resources = parse_directory(tmp_path, errors=errors)

    assert len(resources) == 1
    assert [e.file.name for e in errors] == ["broken.yml"]


def test_config_file_is_not_parsed_as_a_playbook(tmp_path: Path) -> None:
    (tmp_path / ".nis2scan.yml").write_text("- not: a playbook\n  tasks: [{service: {}}]\n")

    assert parse_directory(tmp_path) == []
