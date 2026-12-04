"""The documents of a findings document: report and appendix (report.py, with the module of the scanner: ad_attack_paths.py,
baseline_implementation.py) and dashboard (dashboard.py)."""

from .dashboard import DashboardRenderer
from .report import ReportPart, ReportRenderer

__all__ = ["DashboardRenderer", "ReportPart", "ReportRenderer"]
