"""Cross-platform YAML policy loader with a pure-Python stdlib fallback.

Uses PyYAML (`yaml.safe_load`) when installed (e.g. inside Docker containers),
and automatically falls back to a strict, indentation-aware Python 3.8+ YAML
subset parser when running standalone on Windows/macOS/Linux without `pip`.
"""

from __future__ import annotations

import pathlib
import re
from typing import Any, Dict, List, Tuple, Union


def _strip_inline_comment(line: str) -> str:
    """Remove unquoted trailing `# ...` comments safely."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_scalar(raw: str) -> Any:
    """Convert a YAML scalar token into bool, int, float, None, list, or str."""
    val = raw.strip()
    if val == "" or val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        quote = val[0]
        inner = val[1:-1]
        if quote == '"':
            inner = (
                inner.replace('\\"', '"')
                .replace("\\n", "\n")
                .replace("\\t", "\t")
                .replace("\\\\", "\\")
            )
        else:
            inner = inner.replace("''", "'")
        return inner
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_csv(inner)]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: Dict[str, Any] = {}
        for part in _split_csv(inner):
            if ":" in part:
                k, v = part.split(":", 1)
                out[str(_parse_scalar(k))] = _parse_scalar(v)
        return out
    if re.fullmatch(r"-?[0-9]+", val):
        return int(val)
    if re.fullmatch(r"-?[0-9]+\.[0-9]+", val):
        return float(val)
    return val


def _split_csv(text: str) -> List[str]:
    """Split comma-separated tokens outside quotes."""
    parts: List[str] = []
    buf: List[str] = []
    in_single = False
    in_double = False
    for ch in text:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        if ch == "," and not in_single and not in_double:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _parse_block(lines: List[Tuple[int, str]], index: int, indent: int) -> Tuple[Any, int]:
    """Recursively parse an indented YAML mapping or sequence block."""
    if index >= len(lines):
        return {}, index

    first_indent, first_text = lines[index]
    if first_text.startswith("- ") or first_text == "-":
        items: List[Any] = []
        while index < len(lines):
            cur_indent, cur_text = lines[index]
            if cur_indent < indent:
                break
            if cur_indent != indent or not (cur_text.startswith("- ") or cur_text == "-"):
                break
            rest = cur_text[1:].strip()
            index += 1
            if rest == "":
                if index < len(lines) and lines[index][0] > cur_indent:
                    child, index = _parse_block(lines, index, lines[index][0])
                    items.append(child)
                else:
                    items.append(None)
            elif ":" in rest and not rest.startswith(('"', "'")):
                k, v = rest.split(":", 1)
                item_dict: Dict[str, Any] = {k.strip(): _parse_scalar(v) if v.strip() else None}
                if index < len(lines) and lines[index][0] > cur_indent:
                    extra, index = _parse_block(lines, index, lines[index][0])
                    if isinstance(extra, dict):
                        item_dict.update(extra)
                items.append(item_dict)
            else:
                items.append(_parse_scalar(rest))
        return items, index

    mapping: Dict[str, Any] = {}
    while index < len(lines):
        cur_indent, cur_text = lines[index]
        if cur_indent < indent:
            break
        if cur_indent > indent:
            raise ValueError(f"Unexpected YAML indentation at line: {cur_text!r}")
        if ":" not in cur_text:
            raise ValueError(f"Expected key: value mapping at line: {cur_text!r}")
        key_raw, val_raw = cur_text.split(":", 1)
        key = str(_parse_scalar(key_raw))
        val_str = val_raw.strip()
        index += 1
        if val_str == "":
            if index < len(lines) and lines[index][0] > cur_indent:
                child, index = _parse_block(lines, index, lines[index][0])
                mapping[key] = child
            else:
                mapping[key] = {}
        else:
            mapping[key] = _parse_scalar(val_str)
    return mapping, index


def parse_yaml_stdlib(text: str) -> Dict[str, Any]:
    """Parse a clean YAML policy document using only Python stdlib."""
    cleaned: List[Tuple[int, str]] = []
    for raw_line in text.splitlines():
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip())]:
            raise ValueError("Tabs are not permitted for YAML indentation.")
        no_comment = _strip_inline_comment(raw_line)
        if not no_comment.strip() or no_comment.strip() in ("---", "..."):
            continue
        indent = len(no_comment) - len(no_comment.lstrip(" "))
        cleaned.append((indent, no_comment.strip()))
    if not cleaned:
        return {}
    data, _ = _parse_block(cleaned, 0, cleaned[0][0])
    if not isinstance(data, dict):
        raise ValueError("Policy YAML root must be a mapping.")
    return data


def load_policy(policy_path: Union[str, pathlib.Path]) -> Dict[str, Any]:
    """Load and validate the Zero-Trust guardrail policy YAML file."""
    path = pathlib.Path(policy_path)
    if not path.is_file():
        raise FileNotFoundError(f"Guardrail policy file not found: {path}")

    raw_text = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        data = yaml.safe_load(raw_text)
    except ImportError:
        data = parse_yaml_stdlib(raw_text)

    if not isinstance(data, dict):
        raise ValueError(f"Invalid policy structure in {path}: expected mapping.")

    for required_section in ("ingress", "egress"):
        if required_section not in data or not isinstance(data[required_section], dict):
            raise ValueError(f"Missing required policy section: {required_section}")

    return data
