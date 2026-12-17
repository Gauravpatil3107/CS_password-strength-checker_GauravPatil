"""PassGuard - Cyber Security Password Strength Checker & Secure Generator Web App."""

from __future__ import annotations

import os
from flask import Flask, flash, jsonify, redirect, render_template, request, session, url_for

from database import (
    DEFAULT_DB_PATH,
    create_user,
    get_backend_snapshot,
    get_dashboard_stats,
    init_db,
    log_audit,
    verify_user,
)
from password_engine import (
    analyze_password,
    generate_passphrase,
    generate_secure_password,
)


def create_app(db_path: str | None = None) -> Flask:
    app = Flask(__name__)
    app.secret_key = os.environ.get("PASSGUARD_SECRET_KEY") or os.urandom(24)
    app.config["DB_PATH"] = db_path or os.environ.get("PASSGUARD_DB_PATH") or DEFAULT_DB_PATH

    init_db(app.config["DB_PATH"])

    @app.context_processor
    def inject_user() -> dict[str, object]:
        return {
            "current_user": session.get("username"),
            "current_user_id": session.get("user_id"),
        }

    @app.route("/")
    def index():
        return render_template("index.html", active_page="home")

    @app.route("/dashboard")
    def dashboard():
        stats = get_dashboard_stats(
            user_id=None,
            db_path=app.config["DB_PATH"],
        )
        return render_template("dashboard.html", stats=stats, active_page="dashboard")

    @app.route("/backend-data")
    def backend_data():
        snapshot = get_backend_snapshot(db_path=app.config["DB_PATH"])
        return render_template("backend_data.html", snapshot=snapshot, active_page="backend")

    @app.route("/resources")
    def resources():
        return render_template("resources.html", active_page="resources")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "")
            email = request.form.get("email", "")
            password = request.form.get("password", "")
            ok, msg = create_user(username, email, password, db_path=app.config["DB_PATH"])
            if ok:
                user = verify_user(username, password, db_path=app.config["DB_PATH"])
                if user:
                    session["user_id"] = user["id"]
                    session["username"] = user["username"]
                flash(msg, "success")
                return redirect(url_for("dashboard"))
            flash(msg, "error")
        return render_template("auth.html", mode="register", active_page="auth")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            identifier = request.form.get("identifier", "")
            password = request.form.get("password", "")
            user = verify_user(identifier, password, db_path=app.config["DB_PATH"])
            if user:
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                flash(f"Welcome back, {user['username']}.", "success")
                return redirect(url_for("dashboard"))
            flash("Invalid username/email or password.", "error")
        return render_template("auth.html", mode="login", active_page="auth")

    @app.route("/logout")
    def logout():
        session.clear()
        flash("You have been logged out securely.", "info")
        return redirect(url_for("index"))

    @app.route("/api/analyze", methods=["POST"])
    def api_analyze():
        payload = request.get_json(silent=True) or {}
        password = str(payload.get("password", ""))
        save_audit = bool(payload.get("save_audit", False))

        result = analyze_password(password).to_dict()
        audit_id = None
        if save_audit and password:
            audit_id = log_audit(
                result,
                user_id=session.get("user_id"),
                db_path=app.config["DB_PATH"],
            )
        result["audit_id"] = audit_id
        return jsonify(result)

    @app.route("/api/generate", methods=["POST"])
    def api_generate():
        payload = request.get_json(silent=True) or {}
        mode = payload.get("mode", "password")

        if mode == "passphrase":
            word_count = int(payload.get("word_count", 4))
            separator = str(payload.get("separator", "-"))[:1] or "-"
            generated = generate_passphrase(word_count=word_count, separator=separator)
        else:
            generated = generate_secure_password(
                length=int(payload.get("length", 16)),
                use_upper=bool(payload.get("use_upper", True)),
                use_lower=bool(payload.get("use_lower", True)),
                use_digits=bool(payload.get("use_digits", True)),
                use_symbols=bool(payload.get("use_symbols", True)),
                exclude_ambiguous=bool(payload.get("exclude_ambiguous", True)),
            )

        analysis = analyze_password(generated).to_dict()
        return jsonify({"generated": generated, "analysis": analysis})

    @app.route("/api/stats", methods=["GET"])
    def api_stats():
        stats = get_dashboard_stats(db_path=app.config["DB_PATH"])
        return jsonify(stats)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050, debug=False)
