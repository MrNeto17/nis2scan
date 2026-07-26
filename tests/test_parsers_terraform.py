from pathlib import Path

from nis2scan.parsers.terraform import parse_file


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
