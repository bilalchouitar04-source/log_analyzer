"""Detector package. Import individual modules to avoid optional heavy imports."""

from .rules import RuleDetector
from .statistical import StatisticalDetector

__all__ = ["RuleDetector", "StatisticalDetector"]
