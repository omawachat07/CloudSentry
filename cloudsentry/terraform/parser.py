"""Terraform HCL parser with AST normalization, line range mapping, and expression awareness."""

from __future__ import annotations

import json
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import hcl2

from cloudsentry.core.archive import safe_extract_zip
from cloudsentry.core.exceptions import TerraformParseError


@dataclass
class BlockLocation:
    resource_type: str
    resource_name: str
    line_start: int
    line_end: int
    raw_lines: List[str] = field(default_factory=list)


@dataclass
class ParsedResource:
    resource_type: str
    resource_name: str
    address: str
    attributes: Dict[str, Any]
    source_file: str
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    raw_snippet: str = ""
    is_unresolved: bool = False
    unresolved_vars: List[str] = field(default_factory=list)


@dataclass
class ParsedTerraformFile:
    source_file: str
    raw_content: str
    resources: List[ParsedResource] = field(default_factory=list)
    variables: Dict[str, Any] = field(default_factory=dict)
    locals: Dict[str, Any] = field(default_factory=dict)
    raw_ast: Dict[str, Any] = field(default_factory=dict)


def clean_hcl_value(val: Any) -> Any:
    """Recursively clean quotes and AST artifacts from python-hcl2 values."""
    if isinstance(val, str):
        val = val.strip()
        if (val.startswith('"') and val.endswith('"')) or (
            val.startswith("'") and val.endswith("'")
        ):
            val = val[1:-1]
        return val
    elif isinstance(val, dict):
        clean_dict = {}
        for k, v in val.items():
            if k == "__is_block__":
                continue
            clean_k = clean_hcl_value(k)
            clean_dict[clean_k] = clean_hcl_value(v)
        return clean_dict
    elif isinstance(val, list):
        return [clean_hcl_value(item) for item in val]
    return val


def find_block_locations(content: str) -> Dict[Tuple[str, str], BlockLocation]:
    """Scans content lines to find exact line number spans for Terraform resource blocks."""
    locations: Dict[Tuple[str, str], BlockLocation] = {}
    lines = content.splitlines()

    # Regex matching: resource "type" "name" { or resource type name {
    pattern = re.compile(
        r'^\s*resource\s+["\']?([a-zA-Z0-9_-]+)["\']?\s+["\']?([a-zA-Z0-9_-]+)["\']?\s*\{?'
    )

    i = 0
    while i < len(lines):
        line = lines[i]
        match = pattern.search(line)
        if match:
            rtype, rname = match.group(1), match.group(2)
            start_line = i + 1

            # Find the opening brace if not on same line
            brace_count = 0
            block_lines = []

            for j in range(i, len(lines)):
                current_line = lines[j]
                block_lines.append(current_line)

                # Count braces, taking comments and string literals into account simply
                # Strip single-line comments
                clean_line = re.sub(r"(#|//).*$", "", current_line)
                brace_count += clean_line.count("{")
                brace_count -= clean_line.count("}")

                if brace_count == 0 and "{" in "".join(block_lines):
                    end_line = j + 1
                    locations[(rtype, rname)] = BlockLocation(
                        resource_type=rtype,
                        resource_name=rname,
                        line_start=start_line,
                        line_end=end_line,
                        raw_lines=block_lines,
                    )
                    i = j
                    break
        i += 1

    return locations


def extract_unresolved_expressions(data: Any) -> List[str]:
    """Finds unresolved dynamic expressions or variables in HCL data."""
    unresolved = []
    if isinstance(data, str):
        matches = re.findall(r"\$\{([^}]+)\}", data)
        for m in matches:
            if m.startswith("var.") or m.startswith("local.") or "." in m:
                unresolved.append(m)
    elif isinstance(data, dict):
        for v in data.values():
            unresolved.extend(extract_unresolved_expressions(v))
    elif isinstance(data, list):
        for item in data:
            unresolved.extend(extract_unresolved_expressions(item))
    return list(set(unresolved))


class TerraformParser:
    """Production-grade Terraform parser capable of parsing files and directory trees."""

    def parse_string(
        self, content: str, source_file: str = "inline.tf"
    ) -> ParsedTerraformFile:
        """Parses HCL or .tf.json string content into a normalized AST and resource objects."""
        if not content or not content.strip():
            return ParsedTerraformFile(source_file=source_file, raw_content=content)

        if source_file.endswith(".json") or (
            content.strip().startswith("{") and '"resource"' in content
        ):
            return self._parse_tf_json_string(content, source_file=source_file)

        try:
            raw_ast = hcl2.loads(content)
        except Exception as e:
            # Try to identify line number from error message
            line_no = None
            msg = str(e)
            line_match = re.search(r"line (\d+)", msg)
            if line_match:
                line_no = int(line_match.group(1))
            raise TerraformParseError(
                f"Failed to parse Terraform HCL in '{source_file}': {msg}",
                line=line_no,
                source_file=source_file,
            ) from e

        locations = find_block_locations(content)
        parsed_resources: List[ParsedResource] = []
        raw_resources = raw_ast.get("resource", [])

        for res_entry in raw_resources:
            for rtype_raw, instances in res_entry.items():
                rtype = clean_hcl_value(rtype_raw)
                if not isinstance(instances, dict):
                    continue
                for rname_raw, attributes_raw in instances.items():
                    rname = clean_hcl_value(rname_raw)
                    cleaned_attrs = (
                        clean_hcl_value(attributes_raw)
                        if isinstance(attributes_raw, dict)
                        else {}
                    )
                    address = f"{rtype}.{rname}"

                    loc = locations.get((rtype, rname))
                    line_start = loc.line_start if loc else None
                    line_end = loc.line_end if loc else None
                    snippet = "\n".join(loc.raw_lines) if loc else ""

                    unresolved = extract_unresolved_expressions(cleaned_attrs)

                    parsed_resources.append(
                        ParsedResource(
                            resource_type=rtype,
                            resource_name=rname,
                            address=address,
                            attributes=cleaned_attrs,
                            source_file=source_file,
                            line_start=line_start,
                            line_end=line_end,
                            raw_snippet=snippet,
                            is_unresolved=len(unresolved) > 0,
                            unresolved_vars=unresolved,
                        )
                    )

        parsed_file = ParsedTerraformFile(
            source_file=source_file,
            raw_content=content,
            resources=parsed_resources,
            raw_ast=raw_ast,
        )
        return parsed_file

    def _parse_tf_json_string(
        self, content: str, source_file: str = "inline.tf.json"
    ) -> ParsedTerraformFile:
        """Parses Terraform JSON configuration (.tf.json) format."""
        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            raise TerraformParseError(
                f"Failed to parse Terraform JSON in '{source_file}': {e.msg} at line {e.lineno}",
                line=e.lineno,
                source_file=source_file,
            ) from e

        raw_resources = data.get("resource", [])
        if isinstance(raw_resources, dict):
            # Normalize dict to list of {rtype: {rname: attrs}}
            normalized_list = []
            for rtype, instances in raw_resources.items():
                if isinstance(instances, dict):
                    normalized_list.append({rtype: instances})
            raw_resources = normalized_list

        lines = content.splitlines()
        parsed_resources: List[ParsedResource] = []

        for res_entry in raw_resources:
            if not isinstance(res_entry, dict):
                continue
            for rtype_raw, instances in res_entry.items():
                rtype = clean_hcl_value(rtype_raw)
                if not isinstance(instances, dict):
                    continue
                for rname_raw, attributes_raw in instances.items():
                    rname = clean_hcl_value(rname_raw)
                    cleaned_attrs = (
                        clean_hcl_value(attributes_raw)
                        if isinstance(attributes_raw, dict)
                        else {}
                    )
                    address = f"{rtype}.{rname}"

                    # Approximate line numbers from JSON search
                    start_l = None
                    for l_idx, line_str in enumerate(lines, 1):
                        if f'"{rname}"' in line_str or f'"{rtype}"' in line_str:
                            start_l = l_idx
                            break

                    unresolved = extract_unresolved_expressions(cleaned_attrs)
                    parsed_resources.append(
                        ParsedResource(
                            resource_type=rtype,
                            resource_name=rname,
                            address=address,
                            attributes=cleaned_attrs,
                            source_file=source_file,
                            line_start=start_l,
                            line_end=(start_l + 5) if start_l else None,
                            raw_snippet=json.dumps({address: cleaned_attrs}, indent=2),
                            is_unresolved=len(unresolved) > 0,
                            unresolved_vars=unresolved,
                        )
                    )

        return ParsedTerraformFile(
            source_file=source_file,
            raw_content=content,
            resources=parsed_resources,
            raw_ast=data,
        )

    def parse_file(self, file_path: str | Path) -> ParsedTerraformFile:
        """Parses a single Terraform (.tf or .tf.json) file from disk."""
        path = Path(file_path)
        if not path.is_file():
            raise TerraformParseError(
                f"File not found: {file_path}", source_file=str(file_path)
            )

        try:
            content = path.read_text(encoding="utf-8")
        except Exception as e:
            raise TerraformParseError(
                f"Could not read file {file_path}: {e}", source_file=str(file_path)
            )

        return self.parse_string(content, source_file=str(path.name))

    def parse_directory(self, dir_path: str | Path) -> List[ParsedTerraformFile]:
        """Parses all .tf and .tf.json files inside a directory tree."""
        path = Path(dir_path)
        if not path.is_dir():
            raise TerraformParseError(f"Directory not found: {dir_path}")

        parsed_files = []
        # Support recursive search for .tf and .tf.json files
        tf_files = sorted(set(list(path.rglob("*.tf")) + list(path.rglob("*.tf.json"))))
        for tf_file in tf_files:
            parsed_files.append(self.parse_file(tf_file))
        return parsed_files

    def parse_archive(
        self, zip_source: Union[str, Path, bytes]
    ) -> List[ParsedTerraformFile]:
        """Safely extracts a ZIP archive into a temporary sandbox and parses all Terraform files."""
        with tempfile.TemporaryDirectory(prefix="cloudsentry_tf_zip_") as tmp_dir:
            extracted = safe_extract_zip(zip_source, tmp_dir)
            if not extracted:
                return []
            return self.parse_directory(tmp_dir)
