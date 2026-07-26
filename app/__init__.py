import logging
from pathlib import Path

from flask import Flask

from config.settings import Config


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    _configure_logging()

    from app.api.alerts import alerts_bp
    from app.dashboard.routes import dashboard_bp

    app.register_blueprint(alerts_bp)
    app.register_blueprint(dashboard_bp)
    return app


def _configure_logging() -> None:
    root = logging.getLogger()
    if getattr(root, "_incident_response_configured", False):
        return
    root.setLevel(logging.INFO)
    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    console = logging.StreamHandler()
    console.setFormatter(formatter)
    root.addHandler(console)
    try:
        file_handler = logging.FileHandler(
            Path(__file__).resolve().parent.parent / "irs.log"
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)
    except OSError:
        root.exception("Unable to configure file logging")
    root._incident_response_configured = True
