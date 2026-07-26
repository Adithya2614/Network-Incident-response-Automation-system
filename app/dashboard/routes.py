from flask import Blueprint, render_template

from config.settings import Config


dashboard_bp = Blueprint(
    "dashboard",
    __name__,
    template_folder="templates",
)


@dashboard_bp.get("/dashboard")
def dashboard():
    return render_template("dashboard.html", api_key=Config.API_KEY)
