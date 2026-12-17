"""Python view builders: each turns the report context into one view's HTML fragment."""

from .analysis import view_analysis
from .audit import view_audit
from .brief import view_brief
from .context import ReportContext
from .workbench import view_workbench

__all__ = ["ReportContext", "view_analysis", "view_audit", "view_brief", "view_workbench"]
