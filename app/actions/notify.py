import logging
import smtplib
from email.mime.text import MIMEText
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, TemplateNotFound, select_autoescape

from config.settings import Config


logger = logging.getLogger(__name__)
TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "reporting" / "templates"


class NotifyActions:
    def __init__(self) -> None:
        self.environment = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=select_autoescape(["html", "xml"]),
        )

    def send_email(self, subject, incident, template="generic_alert"):
        if Config.DRY_RUN:
            logger.info(f"[DRY_RUN] Would send email: {subject}")
            return f"DRY_RUN: email '{subject}'"

        try:
            # Render template
            try:
                tmpl = self.environment.get_template(f"{template}.html")
                html_body = tmpl.render(incident=incident)
            except TemplateNotFound:
                html_body = f"<p>Incident {incident.id}: {incident.alert_type} from {incident.source_ip}</p>"

            from email.mime.multipart import MIMEMultipart
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = Config.SMTP_USER
            msg["To"] = Config.ALERT_EMAIL

            msg.attach(MIMEText(html_body, "html"))

            with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=30) as smtp:
                smtp.ehlo()
                smtp.starttls()
                smtp.ehlo()
                smtp.login(Config.SMTP_USER, Config.SMTP_PASS)
                smtp.send_message(msg)

            logger.info(f"Email sent to {Config.ALERT_EMAIL}")
            return f"Email sent to {Config.ALERT_EMAIL}"

        except Exception as e:
            logger.error(f"Email notification failed: {e}")
            return f"ERROR: {e}"
