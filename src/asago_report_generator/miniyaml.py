"""A small reader for the block-style YAML subset that PyYAML's dumper writes.

Covers mappings, sequences (also at the same indent as their key), plain, single
and double quoted scalars that wrap across lines, literal and folded block
scalars, and the empty flow forms. Anchors, tags and quoted keys are not
supported. It exists so the package needs no third-party parser.
"""

from __future__ import annotations

import json
import re

_KEY = re.compile(r"^([A-Za-z0-9_][A-Za-z0-9_./-]*):(?:\s+(.*))?$")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "/": "/", " ": " ", "0": "\0"}
_INT = re.compile(r"^[-+]?\d+$")
_FLOAT = re.compile(r"^[-+]?(\d+\.\d*|\.\d+|\d+)([eE][-+]?\d+)?$")


class YamlError(ValueError):
    pass


def loads(text: str):
    return _Parser(text).document()


def _is_seq(content: str) -> bool:
    return content == "-" or content.startswith("- ")


def _plain(token: str):
    if token in ("", "~", "null", "Null", "NULL"):
        return None
    if token in ("true", "True", "TRUE"):
        return True
    if token in ("false", "False", "FALSE"):
        return False
    if _INT.match(token):
        return int(token)
    if _FLOAT.match(token) and any(c in token for c in ".eE"):
        return float(token)
    return token


def _unescape(body: str) -> str:
    out, i = [], 0
    while i < len(body):
        ch = body[i]
        if ch != "\\" or i + 1 >= len(body):
            out.append(ch)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in "uUx":
            width = {"x": 2, "u": 4, "U": 8}[nxt]
            out.append(chr(int(body[i + 2 : i + 2 + width], 16)))
            i += 2 + width
        else:
            out.append(_ESCAPES.get(nxt, nxt))
            i += 2
    return "".join(out)


class _Parser:
    def __init__(self, text: str):
        self.raw = text.splitlines()
        self.i = 0

    def document(self):
        cur = self._cur()
        if cur is None:
            return None
        if cur[1] == "---":
            self.i += 1
            cur = self._cur()
        return None if cur is None else self.block(cur[0] - 1)

    def _cur(self):
        while self.i < len(self.raw):
            line = self.raw[self.i]
            if line.strip() and not line.lstrip().startswith("#"):
                indent = len(line) - len(line.lstrip(" "))
                return indent, line[indent:].rstrip()
            self.i += 1
        return None

    def block(self, parent: int):
        cur = self._cur()
        if cur is None:
            return None
        indent, content = cur
        if _is_seq(content):
            return self.seq(indent)
        if _KEY.match(content):
            return self.map(indent)
        self.i += 1
        return self.value(content, parent)

    def seq(self, indent: int):
        items = []
        while True:
            cur = self._cur()
            if cur is None or cur[0] != indent or not _is_seq(cur[1]):
                return items
            content = cur[1]
            rest = content[1:].lstrip(" ")
            offset = len(content) - len(rest)
            if not rest:
                self.i += 1
                nxt = self._cur()
                items.append(self.block(indent) if nxt and nxt[0] > indent else None)
            elif _KEY.match(rest) or _is_seq(rest):
                self.raw[self.i] = " " * (indent + offset) + rest
                items.append(
                    self.seq(indent + offset) if _is_seq(rest) else self.map(indent + offset)
                )
            else:
                self.i += 1
                items.append(self.value(rest, indent))

    def map(self, indent: int):
        result = {}
        while True:
            cur = self._cur()
            if cur is None or cur[0] != indent:
                return result
            match = _KEY.match(cur[1])
            if not match:
                return result
            key, rest = match.group(1), match.group(2)
            self.i += 1
            if not rest:
                nxt = self._cur()
                if nxt and nxt[0] > indent:
                    result[key] = self.block(indent)
                elif nxt and nxt[0] == indent and _is_seq(nxt[1]):
                    result[key] = self.seq(indent)
                else:
                    result[key] = None
            else:
                result[key] = self.value(rest, indent)

    def value(self, rest: str, indent: int):
        if rest[0] in "|>":
            return self._block_scalar(rest, indent)
        if rest[0] in "'\"":
            return self._quoted(rest)
        if rest in ("[]", "{}"):
            return [] if rest == "[]" else {}
        if rest[0] in "[{":
            try:
                return json.loads(rest)
            except ValueError:
                return rest
        parts = [rest]
        while self.i < len(self.raw):
            line = self.raw[self.i]
            if not line.strip():
                break
            if len(line) - len(line.lstrip(" ")) <= indent:
                break
            parts.append(line.strip())
            self.i += 1
        return _plain(" ".join(parts))

    def _quoted(self, first: str):
        quote = first[0]
        buf = first
        while True:
            end = self._close(buf, quote)
            if end is not None:
                break
            if self.i >= len(self.raw):
                raise YamlError("unterminated quoted scalar")
            nxt = self.raw[self.i].strip()
            self.i += 1
            if quote == '"' and buf.endswith("\\") and not buf.endswith("\\\\"):
                buf = buf[:-1] + nxt
            elif not nxt:
                buf += "\n"
            else:
                buf += ("" if buf.endswith("\n") else " ") + nxt
        body = buf[1:end]
        return body.replace("''", "'") if quote == "'" else _unescape(body)

    @staticmethod
    def _close(buf: str, quote: str):
        i = 1
        while i < len(buf):
            ch = buf[i]
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                if quote == "'" and buf[i + 1 : i + 2] == "'":
                    i += 2
                    continue
                return i
            i += 1
        return None

    def _block_scalar(self, header: str, indent: int):
        lines, block_indent = [], None
        while self.i < len(self.raw):
            line = self.raw[self.i]
            if line.strip():
                lead = len(line) - len(line.lstrip(" "))
                if lead <= indent:
                    break
                block_indent = lead if block_indent is None else block_indent
                lines.append(line[block_indent:])
            else:
                lines.append("")
            self.i += 1
        while lines and not lines[-1]:
            lines.pop()
        if header[0] == "|":
            text = "\n".join(lines)
        else:
            text = " ".join(lines).replace("  ", "\n")
        return text if "-" in header else text + "\n"
