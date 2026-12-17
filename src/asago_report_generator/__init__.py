"""Stateless report generator: run directory -> bundle -> report model -> Markdown and HTML."""

from .cli import generate
from .html_renderer import render_html
from .loader import load_bundle, load_run_dir
from .markdown_renderer import render_markdown
from .model import SCHEMA_VERSION, interpret_envelopes

__all__ = [
    "SCHEMA_VERSION",
    "generate",
    "interpret_envelopes",
    "load_bundle",
    "load_run_dir",
    "render_html",
    "render_markdown",
]
