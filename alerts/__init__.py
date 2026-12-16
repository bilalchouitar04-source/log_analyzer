"""Cooldown-guarded alert dispatchers."""

from .base import DispatchResult, Dispatcher
from .cooldown import CooldownGuard
from .email import EmailDispatcher
from .manager import AlertManager
from .telegram import TelegramDispatcher
from .webhook import WebhookDispatcher

__all__ = [
    "AlertManager",
    "CooldownGuard",
    "DispatchResult",
    "Dispatcher",
    "EmailDispatcher",
    "TelegramDispatcher",
    "WebhookDispatcher",
]
