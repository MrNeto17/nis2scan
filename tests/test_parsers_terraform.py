from pathlib import Path

from nis2scan.models import ParseIssue
from nis2scan.parsers.terraform import parse_directory, parse_file


def test_parses_resource_type_name_attributes_and_line(tmp_path: Path) -> None:
    tf_file = tmp_path / "main.tf"
    tf_file.write_text(
        'resource "aws_s3_bucket" "data" {\n'
        '  bucket = "my-data-bucket"\n'
        '  acl    = "public-read"\n'
        "}\n"
    )

    resources = parse_file(tf_file)

    assert len(resources) == 1
    resource = resources[0]
    assert resource.type == "aws_s3_bucket"
    assert resource.name == "data"
    assert resource.attributes["bucket"] == "my-data-bucket"
    assert resource.attributes["acl"] == "public-read"
    assert resource.source_file == tf_file
    assert resource.line == 1


def test_multiple_resources_get_distinct_line_numbers(tmp_path: Path) -> None:
    tf_file = tmp_path / "main.tf"
    tf_file.write_text(
        'resource "aws_s3_bucket" "data" {\n'
        '  bucket = "my-data-bucket"\n'
        "}\n"
        "\n"
        'resource "aws_security_group" "web" {\n'
        '  name = "web-sg"\n'
        "\n"
        "  ingress {\n"
        "    from_port   = 22\n"
        "    to_port     = 22\n"
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }\n"
        "}\n"
    )

    resources = parse_file(tf_file)

    assert [r.line for r in resources] == [1, 5]
    sg = resources[1]
    assert sg.attributes["ingress"][0]["cidr_blocks"] == ["0.0.0.0/0"]


def test_module_block_is_parsed_as_module_type(tmp_path: Path) -> None:
    tf_file = tmp_path / "main.tf"
    tf_file.write_text('module "vpc" {\n  source = "github.com/example/terraform-vpc"\n}\n')

    resources = parse_file(tf_file)

    assert len(resources) == 1
    assert resources[0].type == "module"
    assert resources[0].name == "vpc"
    assert resources[0].attributes["source"] == "github.com/example/terraform-vpc"
    assert resources[0].line == 1


def test_block_end_line_is_recorded(tmp_path: Path) -> None:
    tf_file = tmp_path / "main.tf"
    tf_file.write_text('resource "aws_s3_bucket" "data" {\n  bucket = "b"\n  acl = "x"\n}\n')

    assert parse_file(tf_file)[0].end_line == 4


def test_nested_block_markers_are_stripped(tmp_path: Path) -> None:
    tf_file = tmp_path / "main.tf"
    tf_file.write_text(
        'resource "aws_security_group" "web" {\n  ingress {\n    from_port = 22\n  }\n}\n'
    )

    assert parse_file(tf_file)[0].attributes["ingress"] == [{"from_port": 22}]


def test_variable_defaults_and_locals_are_resolved(tmp_path: Path) -> None:
    tf_file = tmp_path / "main.tf"
    tf_file.write_text(
        'variable "open" { default = ["0.0.0.0/0"] }\n'
        'variable "encrypted" {\n  default = false\n}\n'
        'locals {\n  world = "0.0.0.0/0"\n  enc = var.encrypted\n}\n'
        'resource "aws_security_group" "web" {\n'
        "  ingress {\n"
        "    cidr_blocks = var.open\n"
        "    ipv6_cidr_blocks = [local.world]\n"
        "  }\n"
        '  description = "encrypted=${local.enc}"\n'
        "  storage_encrypted = local.enc\n"
        "  unknown = var.not_declared\n"
        "}\n"
    )

    attributes = parse_file(tf_file)[0].attributes

    assert attributes["ingress"][0]["cidr_blocks"] == ["0.0.0.0/0"]
    assert attributes["ingress"][0]["ipv6_cidr_blocks"] == ["0.0.0.0/0"]
    assert attributes["storage_encrypted"] is False
    assert attributes["description"] == "encrypted=false"
    assert attributes["unknown"] == "${var.not_declared}"


def test_variables_resolve_across_files_and_tfvars_override_defaults(tmp_path: Path) -> None:
    (tmp_path / "variables.tf").write_text(
        'variable "acl" { default = "private" }\nvariable "enc" { default = true }\n'
    )
    (tmp_path / "main.tf").write_text(
        'resource "aws_s3_bucket" "b" {\n  acl = var.acl\n  enc = var.enc\n}\n'
    )
    (tmp_path / "terraform.tfvars").write_text('acl = "public-read"\n')

    resources = parse_directory(tmp_path)

    assert resources[0].attributes == {"acl": "public-read", "enc": True}


def test_variables_do_not_leak_between_modules(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "vars.tf").write_text('variable "acl" { default = "public-read" }\n')
    (tmp_path / "b" / "main.tf").write_text('resource "aws_s3_bucket" "b" {\n  acl = var.acl\n}\n')

    resources = parse_directory(tmp_path)

    assert resources[0].attributes["acl"] == "${var.acl}"


def test_unparseable_file_is_reported_and_skipped(tmp_path: Path) -> None:
    (tmp_path / "broken.tf").write_text('resource "aws_s3_bucket" "x" {\n')
    (tmp_path / "ok.tf").write_text('resource "aws_s3_bucket" "y" {\n  acl = "private"\n}\n')
    errors: list[ParseIssue] = []

    resources = parse_directory(tmp_path, errors=errors)

    assert [r.name for r in resources] == ["y"]
    assert len(errors) == 1
    assert errors[0].file.name == "broken.tf"
    assert errors[0].message


def test_tool_cache_directories_are_not_scanned(tmp_path: Path) -> None:
    cache = tmp_path / ".terraform" / "modules" / "vpc"
    cache.mkdir(parents=True)
    (cache / "main.tf").write_text('resource "aws_s3_bucket" "vendored" {}\n')
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "mine" {}\n')

    assert [r.name for r in parse_directory(tmp_path)] == ["mine"]


def test_exclude_globs_are_applied(tmp_path: Path) -> None:
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "old.tf").write_text('resource "aws_s3_bucket" "old" {}\n')
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "new" {}\n')

    assert [r.name for r in parse_directory(tmp_path, exclude=["legacy/*"])] == ["new"]


def test_utf8_with_bom_and_accents_is_read(tmp_path: Path) -> None:
    tf_file = tmp_path / "main.tf"
    tf_file.write_bytes(
        "\ufeff# Configuração de produção\n"
        'resource "aws_s3_bucket" "b" {\n  acl = "private"\n}\n'.encode()
    )

    assert parse_file(tf_file)[0].attributes["acl"] == "private"
