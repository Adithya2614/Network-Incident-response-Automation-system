import logging
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from config.settings import Config


logger = logging.getLogger(__name__)
TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"


class ReportGenerator:
    def __init__(self) -> None:
        self.environment = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=select_autoescape(["html", "xml"]),
        )

    def generate(self, incident, fmt: str = "pdf") -> str:
        try:
            report_dir = Path(Config.REPORT_DIR)
            report_dir.mkdir(parents=True, exist_ok=True)
            generated_at = datetime.now(timezone.utc)
            timestamp = generated_at.strftime("%Y%m%d_%H%M%S")
            stem = report_dir / f"incident_{incident.id[:8]}_{timestamp}"
            html_path = stem.with_suffix(".html")
            successful = sum(
                1 for action in incident.actions_taken if action.get("success")
            )
            html = self.environment.get_template("report.html").render(
                incident=incident,
                generated_at=generated_at,
                alert_count=len(incident.alerts),
                action_count=len(incident.actions_taken),
                success_count=successful,
            )
            html_path.write_text(html, encoding="utf-8")
            if fmt.lower() != "pdf":
                return str(html_path)
            try:
                from weasyprint import HTML

                pdf_path = stem.with_suffix(".pdf")
                HTML(string=html, base_url=str(TEMPLATE_DIR)).write_pdf(str(pdf_path))
                return str(pdf_path)
            except Exception:
                logger.exception("PDF generation unavailable; returning HTML report")
                return str(html_path)
        except Exception as exc:
            logger.exception("Report generation failed")
            return f"ERROR: {exc}"
