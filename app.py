"""SentinelPatch Flask application."""
import os

from flask import Flask, jsonify, render_template, request

try:  # optional: load .env if python-dotenv is installed
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from src.analyzer import InputError, analyze
from src.model_service import get_model_service
from src.remediation import remediate
from src.security_rules import CATEGORIES, SUPPORTED_LANGUAGES


def create_app():
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        return resp

    @app.get("/")
    def index():
        return render_template("index.html", languages=SUPPORTED_LANGUAGES, categories=CATEGORIES)

    @app.get("/api/health")
    def health():
        svc = get_model_service()
        return jsonify(status="ok", model_configured=svc.configured,
                       engine="model" if svc.configured else "rule-based-fallback")

    @app.post("/api/analyze")
    def api_analyze():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="Send a JSON body with 'code', 'language' and 'category'."), 400
        try:
            result = analyze(data.get("code"), data.get("language"), data.get("category", "auto"))
        except InputError as exc:
            return jsonify(error=str(exc)), 400
        result["remediation"] = remediate(data["code"], result["language"], result["findings"])
        result["model"] = get_model_service().suggest_patch(
            data["code"], result["language"], result["findings"]).to_dict()
        return jsonify(result)

    @app.errorhandler(413)
    def too_large(_):
        return jsonify(error="Request is too large."), 413

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "5000")),
            debug=os.getenv("FLASK_DEBUG", "false").lower() == "true")
