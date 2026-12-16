"""GUI (and optional CLI) entry point for the Intelligent Log Analysis Tool."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

_VENV_SITE = Path(__file__).resolve().parent / ".venv" / "Lib" / "site-packages"
if _VENV_SITE.is_dir() and str(_VENV_SITE) not in sys.path:
    sys.path.insert(0, str(_VENV_SITE))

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


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and (args[0] == "--cli" or args[0] in {"scan", "watch", "report", "status", "reset-db"}):
        from cli import main as cli_main

        cli_args = args[1:] if args[0] == "--cli" else args
        return cli_main(cli_args)

    config = load_config()
    configure_logging(config)
    storage = Storage(resolve_path(config.get("app", {}).get("db_path", "data/log_analyzer.db")))
    storage.initialize()

    if PYSIDE_AVAILABLE:
        from PySide6.QtGui import QIcon
        from PySide6.QtWidgets import QApplication

        from core.config import project_root

        logger.info("GUI toolkit: PySide6")
        application = QApplication(sys.argv)
        logo = project_root() / "assets" / "logo.svg"
        if logo.is_file():
            application.setWindowIcon(QIcon(str(logo)))
        window = PySideMainWindow(config, storage)
        window.show()
        exit_code = int(application.exec())
        window.worker.stop()
        window.worker.wait(3000)
        window.worker.close()
        return exit_code

    toolkit = "CustomTkinter" if CTK_AVAILABLE else "tkinter"
    logger.info("GUI toolkit: %s", toolkit)
    window_fallback = TkMainWindow(config, storage)
    window_fallback.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
