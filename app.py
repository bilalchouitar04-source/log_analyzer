"""GUI entry point for the Intelligent Log Analysis Tool."""

from __future__ import annotations

import logging
import sys

from core.config import load_config, resolve_path
from core.storage import Storage
from gui.main_window import CTK_AVAILABLE, PYSIDE_AVAILABLE, PySideMainWindow, TkMainWindow

logger = logging.getLogger("log_analyzer")


def configure_logging(config: dict) -> None:
    settings = config.get("logging", {})
    level = getattr(logging, str(settings.get("level", "INFO")).upper(), logging.INFO)
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    log_file = settings.get("file")
    if log_file:
        path = resolve_path(str(log_file))
        path.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(path, encoding="utf-8"))
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )


def main() -> int:
    config = load_config()
    configure_logging(config)
    storage = Storage(resolve_path(config.get("app", {}).get("db_path", "data/log_analyzer.db")))
    storage.initialize()

    if PYSIDE_AVAILABLE:
        from PySide6.QtWidgets import QApplication

        logger.info("GUI toolkit: PySide6")
        application = QApplication(sys.argv)
        window = PySideMainWindow(config, storage)
        window.show()
        exit_code = int(application.exec())
        window.worker.stop()
        window.worker.wait(3000)
        return exit_code

    toolkit = "CustomTkinter" if CTK_AVAILABLE else "tkinter"
    logger.info("GUI toolkit: %s", toolkit)
    window_fallback = TkMainWindow(config, storage)
    window_fallback.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
