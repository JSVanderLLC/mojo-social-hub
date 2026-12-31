"""The hub's web app: admin sign-in, connect accounts, test post, read replies."""
import hmac
import os
import secrets
import time
from functools import wraps

from flask import (Flask, abort, flash, redirect, render_template, request,
                   session, url_for)

from .config import Config
from .providers import NETWORKS, SIGN_INS, ProviderError, tiktok
from .store import Store

STATE_TTL = 600  # seconds a sign-in attempt stays valid


def create_app(config=None, http=None):
    cfg = config or Config.from_env()
    missing = cfg.missing_required()
    if missing:
        raise RuntimeError("Missing settings: " + ", ".join(missing))

    app = Flask(__name__)
    app.secret_key = cfg.secret_key
    app.config.update(
        # Its own name: other mojosystems.io apps set a domain-wide "session" cookie,
        # and a browser sends both, so sharing the name breaks sign-in here.
        SESSION_COOKIE_NAME="hub_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",  # Lax so the cookie survives the return from a network
        SESSION_COOKIE_SECURE=cfg.base_url.startswith("https://"),
        PERMANENT_SESSION_LIFETIME=12 * 3600,
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    store = Store(cfg.db_path, cfg.token_key)
    app.extensions["hub_store"] = store

    # ---- helpers -------------------------------------------------------
    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("admin"):
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def check_csrf():
        if request.method == "POST":
            if request.endpoint == "tiktok_draft" and session.get("admin"):
                # Set before the form is read. Only the signed-in admin may send a large body.
                request.max_content_length = tiktok.MAX_VIDEO_BYTES + 64 * 1024
            sent = request.form.get("csrf", "")
            if not hmac.compare_digest(sent, session.get("csrf", "")) or not sent:
                abort(400, "This form expired. Go back, reload the page and try again.")

    @app.after_request
    def security_headers(response):
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'"
        )
        return response

    def load_connection(provider, account_id):
        """Fetch a connection and renew its token first if it is about to lapse."""
        network = NETWORKS.get(provider)
        if network is None:
            abort(404)
        conn = store.get_connection(provider, account_id)
        if conn is None:
            abort(404)
        fresh = network.refresh(cfg, conn, session=http)
        if fresh:
            secrets_, expires_at = fresh
            store.save_connection(provider, account_id, conn["account_name"], secrets_, expires_at)
            conn["secrets"], conn["expires_at"] = secrets_, expires_at
        return network, conn

    # ---- admin sign-in -------------------------------------------------
    failures = {"count": 0, "until": 0.0}

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            if time.time() < failures["until"]:
                flash("Too many wrong passwords. Wait a minute and try again.")
            elif hmac.compare_digest(request.form.get("password", "").encode(),
                                     cfg.admin_password.encode()):
                failures.update(count=0, until=0.0)
                session.clear()
                session["admin"] = True
                session.permanent = True
                return redirect(url_for("home"))
            else:
                failures["count"] += 1
                if failures["count"] >= 5:
                    failures.update(count=0, until=time.time() + 60)
                flash("Wrong password.")
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    # ---- home ----------------------------------------------------------
    @app.get("/")
    @login_required
    def home():
        sign_ins = [{
            "name": name, "label": module.LABEL, "configured": module.configured(cfg),
            "callback": cfg.callback_url(name),
        } for name, module in SIGN_INS.items()]
        connections = store.list_connections()
        for conn in connections:
            conn["label"] = NETWORKS[conn["provider"]].LABEL
        posts = store.list_posts()
        for post in posts:
            post["label"] = NETWORKS[post["provider"]].LABEL
        return render_template("home.html", sign_ins=sign_ins, connections=connections,
                               posts=posts, now=int(time.time()))

    # ---- connect an account -------------------------------------------
    @app.post("/connect/<name>")
    @login_required
    def connect(name):
        module = SIGN_INS.get(name)
        if module is None:
            abort(404)
        if not module.configured(cfg):
            flash(f"{module.LABEL} has no app keys on the server yet.")
            return redirect(url_for("home"))
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        session["oauth"] = {"name": name, "state": state, "verifier": verifier,
                            "at": int(time.time())}
        # Not a redirect: the page's form-action policy also applies to redirects
        # that follow a form post, and browsers silently block the hop to the network.
        return render_template("leaving.html", label=module.LABEL,
                               url=module.authorize_url(cfg, state, verifier))

    @app.get("/callback/<name>")
    @login_required
    def callback(name):
        module = SIGN_INS.get(name)
        pending = session.pop("oauth", None)
        if module is None:
            abort(404)
        if (not pending or pending["name"] != name
                or time.time() - pending["at"] > STATE_TTL
                or not hmac.compare_digest(pending["state"], request.args.get("state", ""))):
            flash("That sign-in could not be matched to a request from this hub. Start again.")
            return redirect(url_for("home"))
        if request.args.get("error") or not request.args.get("code"):
            flash(f"{module.LABEL} sign-in was cancelled or refused.")
            return redirect(url_for("home"))
        try:
            connections = module.finish(cfg, request.args["code"], pending["verifier"], session=http)
        except ProviderError as exc:
            flash(str(exc))
            return redirect(url_for("home"))
        for conn in connections:
            store.save_connection(conn["provider"], conn["account_id"], conn["account_name"],
                                  conn["secrets"], conn["expires_at"])
        names = ", ".join(c["account_name"] for c in connections)
        flash(f"Connected: {names}.")
        return redirect(url_for("home"))

    @app.post("/disconnect/<provider>/<account_id>")
    @login_required
    def disconnect(provider, account_id):
        store.delete_connection(provider, account_id)
        flash("Removed from the hub. To fully revoke access, also remove the app in that network's settings.")
        return redirect(url_for("home"))

    # ---- test post: write, review, then publish ------------------------
    @app.route("/post/<provider>/<account_id>", methods=["GET", "POST"])
    @login_required
    def compose(provider, account_id):
        if provider == tiktok.NAME:
            return redirect(url_for("tiktok_draft", account_id=account_id))
        network = NETWORKS.get(provider)
        conn = store.get_connection(provider, account_id) if network else None
        if conn is None:
            abort(404)
        text = request.form.get("text", "").strip()
        image_url = request.form.get("image_url", "").strip()
        step = request.form.get("step", "write")
        problem = None
        if request.method == "POST":
            if not text:
                problem = "Write something first."
            elif len(text) > network.MAX_CHARS:
                problem = f"{network.LABEL} allows {network.MAX_CHARS} characters. This is {len(text)}."
            elif image_url and not image_url.startswith("https://"):
                problem = "The picture address must start with https://."
            elif provider == "instagram" and not image_url:
                problem = "Instagram posts need a picture. Give the public web address of a JPEG."
            if problem:
                step = "write"
            elif step == "publish":
                try:
                    network, conn = load_connection(provider, account_id)
                    remote_id = network.post_text(cfg, conn, text, image_url or None, session=http)
                except ProviderError as exc:
                    problem, step = str(exc), "write"
                else:
                    store.record_post(provider, account_id, remote_id, text)
                    flash(f"Published to {network.LABEL} as {conn['account_name']}.")
                    return redirect(url_for("home"))
            else:
                step = "review"
        return render_template("compose.html", network=network, conn=conn, text=text,
                               image_url=image_url, step=step, problem=problem,
                               provider=provider)

    # ---- TikTok: send a video to the account's drafts -------------------
    @app.route("/tiktok/<account_id>", methods=["GET", "POST"])
    @login_required
    def tiktok_draft(account_id):
        conn = store.get_connection(tiktok.NAME, account_id)
        if conn is None:
            abort(404)
        problem = None
        if request.method == "POST":
            video = request.files.get("video")
            name = video.filename if video else ""
            content_type = tiktok.VIDEO_TYPES.get(os.path.splitext(name)[1].lower())
            size = video.stream.seek(0, os.SEEK_END) if video else 0
            if not name:
                problem = "Choose a video first."
            elif content_type is None:
                problem = "TikTok takes MP4, MOV or WebM videos."
            elif not size:
                problem = "That file is empty."
            elif size > tiktok.MAX_VIDEO_BYTES:
                problem = f"The hub can send videos up to {tiktok.MAX_VIDEO_MB} MB."
            else:
                video.stream.seek(0)
                try:
                    _, conn = load_connection(tiktok.NAME, account_id)
                    publish_id = tiktok.send_draft(cfg, conn, video.stream, size, content_type,
                                                   session=http)
                except ProviderError as exc:
                    problem = str(exc)
                else:
                    store.record_post(tiktok.NAME, account_id, publish_id, f"Video draft: {name}")
                    flash("Sent to TikTok. Look for a notification in your TikTok inbox to finish and post it.")
                    return redirect(url_for("home"))
        return render_template("tiktok.html", conn=conn, problem=problem,
                               max_mb=tiktok.MAX_VIDEO_MB)

    @app.get("/tiktok/<account_id>/status")
    @login_required
    def tiktok_status(account_id):
        publish_id = request.args.get("post", "")
        if not publish_id:
            abort(404)
        try:
            _, conn = load_connection(tiktok.NAME, account_id)
            flash(tiktok.draft_status(cfg, conn, publish_id, session=http))
        except ProviderError as exc:
            flash(str(exc))
        return redirect(url_for("home"))

    # ---- read replies --------------------------------------------------
    @app.get("/replies/<provider>/<account_id>")
    @login_required
    def replies(provider, account_id):
        remote_id = request.args.get("post", "")
        if provider == tiktok.NAME or (provider != "x" and not remote_id):
            abort(404)
        network = NETWORKS.get(provider)
        conn = store.get_connection(provider, account_id) if network else None
        if conn is None:
            abort(404)
        problem, items = None, []
        try:
            network, conn = load_connection(provider, account_id)
            items = network.list_replies(cfg, conn, remote_id, session=http)
        except ProviderError as exc:
            problem = str(exc)
        return render_template("replies.html", network=network, conn=conn, items=items,
                               problem=problem, provider=provider)

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    return app
