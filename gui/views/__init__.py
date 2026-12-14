"""GUI tab views."""

from .dashboard import AVAILABLE as DASHBOARD_AVAILABLE
from .dashboard import DashboardView
from .incidents import IncidentsView
from .log_explorer import LogExplorerView
from .rules import RulesView

__all__ = [
    "DASHBOARD_AVAILABLE",
    "DashboardView",
    "IncidentsView",
    "LogExplorerView",
    "RulesView",
]
