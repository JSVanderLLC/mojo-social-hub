"""The hub's web app: public pages, sign-in, connect accounts, post, read replies."""
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime
from zoneinfo import ZoneInfo
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import assistant
from .config import Config
from .providers import NETWORKS, SIGN_INS, ProviderError, linkedin, tiktok
from .store import FAILED, OWNER_ID, PENDING, SENDING, Store

STATE_TTL = 600  # seconds a sign-in attempt stays valid
INVITE_TTL = 14 * 86400
RESET_TTL = 86400
MIN_PASSWORD = 10
TEXT_ONLY = ("x", linkedin.NAME)  # networks the hub cannot send a picture to yet
NO_REPLIES = (tiktok.NAME, linkedin.NAME)  # networks whose replies the hub may not read
NEEDS_PICTURE = ("instagram",)
NO_CSRF = ("mcp", "oauth_register", "oauth_token")  # called by apps with a token or a one-time code, not by a browser form
STUCK_AFTER = 120  # seconds before a delivery left mid-send may be tried again
MAX_TARGETS = 20
LATE_LIMIT = 3600  # a scheduled post this many seconds overdue is not sent
SCHEDULER_EVERY = 20  # seconds between looks for posts that have come due
RESULT_NETWORKS = ("instagram", "facebook", "x")  # where the hub can read a post's numbers
RESULTS_EVERY = 86400  # read each profile's numbers once a day; X bills every post it returns
RESULTS_WINDOW = 30 * 86400  # how far back to read; X drops click numbers after 30 days
RESULTS_LOOK = 900  # seconds between the scheduler's looks for profiles due a read
CHECK_NOW_GAP = 600  # a free network can be read again by hand after this long
USUAL_NEEDS = 3  # posts with views on a profile before "your usual" means anything
MAX_LABELS, MAX_LABEL = 8, 30
# Our name for each number, and the words the page shows for it, in display order.
NUMBER_WORDS = (("views", "views"), ("viewers", "viewers"), ("reach", "reached"), ("likes", "likes"),
                ("reactions", "reactions"), ("comments", "comments"), ("replies", "replies"),
                ("reposts", "reposts"), ("quotes", "quotes"), ("shares", "shares"), ("saves", "saves"),
                ("bookmarks", "bookmarks"), ("link_clicks", "link clicks"), ("clicks", "clicks"),
                ("profile_clicks", "profile clicks"), ("profile_visits", "profile visits"),
                ("follows", "follows"))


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
            if g.account is None:
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def owner_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.account is None:
                return redirect(url_for("owner_login"))
            if not g.is_owner:
                abort(404)
            return view(*args, **kwargs)
        return wrapped

    def sign_in(account):
        after = session.get("next")
        session.clear()
        if after:
            session["next"] = after
        session["account"], session["version"] = account["id"], account["version"]
        session.permanent = True

    def may_connect(name):
        """Customers only get networks the owner has opened to them."""
        return g.is_owner or name in cfg.customer_networks

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    app.jinja_env.globals["contact_email"] = cfg.contact_email

    @app.before_request
    def load_account():
        """Read the account fresh each time, so deletion or a reset signs it out at once."""
        account = store.get_account(session["account"]) if "account" in session else None
        if account and account["version"] != session.get("version"):
            account = None
        g.account = account
        g.is_owner = bool(account) and account["id"] == OWNER_ID

    @app.before_request
    def check_csrf():
        if request.method == "POST" and request.endpoint not in NO_CSRF:
            if request.endpoint == "tiktok_draft" and g.account:
                # Set before the form is read. Only a signed-in account may send a large body.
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

    def load_connection(provider, account_id, owner=None):
        """Fetch a connection and renew its token first if it is about to lapse."""
        owner = owner or g.account["id"]
        network = NETWORKS.get(provider)
        if network is None:
            abort(404)
        conn = store.get_connection(owner, provider, account_id)
        if conn is None:
            abort(404)
        fresh = network.refresh(cfg, conn, session=http)
        if fresh:
            secrets_, expires_at = fresh
            store.save_connection(owner, provider, account_id, conn["account_name"], secrets_, expires_at)
            conn["secrets"], conn["expires_at"] = secrets_, expires_at
        return network, conn

    # ---- public pages ---------------------------------------------------
    @app.get("/")
    def landing():
        return render_template("landing.html")

    @app.get("/privacy")
    def privacy():
        return render_template("privacy.html")

    @app.get("/terms")
    def terms():
        return render_template("terms.html")

    # ---- sign-in --------------------------------------------------------
    failures = {}  # who is signing in -> (wrong tries, locked until)
    # Checked when an email is unknown, so the answer takes as long either way.
    no_such_account = generate_password_hash(secrets.token_urlsafe(16))

    def attempt(who, check):
        """Run a password check, allowing five wrong tries before a minute's wait."""
        now = time.time()
        for key in [k for k, (_, at) in failures.items() if at < now - 600]:
            del failures[key]
        count, at = failures.get(who, (0, 0))
        if count >= 5 and now < at + 60:
            flash("Too many wrong passwords. Wait a minute and try again.")
            return False
        if check():
            failures.pop(who, None)
            return True
        failures[who] = (1 if count >= 5 else count + 1, now)
        flash("Wrong email or password." if who != "owner" else "Wrong password.")
        return False

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()[:254]
            account = store.find_account(email) if email else None
            saved = (account or {}).get("password_hash")
            if attempt(email, lambda: check_password_hash(
                    saved or no_such_account, request.form.get("password", "")) and bool(saved)):
                sign_in(account)
                return redirect(url_for("home"))
        return render_template("login.html", owner=False)

    @app.route("/owner", methods=["GET", "POST"])
    def owner_login():
        if request.method == "POST":
            if attempt("owner", lambda: hmac.compare_digest(
                    request.form.get("password", "").encode(), cfg.admin_password.encode())):
                sign_in(store.get_account(OWNER_ID))
                return redirect(url_for("home"))
        return render_template("login.html", owner=True)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("landing"))

    def password_problem():
        password = request.form.get("password", "")
        if len(password) < MIN_PASSWORD:
            return f"Use a password of at least {MIN_PASSWORD} characters."
        if password != request.form.get("again", ""):
            return "The two passwords do not match."
        return None

    @app.route("/join/<token>", methods=["GET", "POST"])
    def join(token):
        if not store.link_is_good("invite", token):
            return render_template("dead_link.html"), 404
        problem = None
        business = request.form.get("business", "").strip()
        email = request.form.get("email", "").strip().lower()
        if request.method == "POST":
            if not business or len(business) > 100:
                problem = "Give your business name, up to 100 characters."
            elif len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                problem = "Give a valid email address."
            elif request.form.get("agree") != "yes":
                problem = "Please read and accept the terms and privacy policy."
            else:
                problem = password_problem()
            if not problem:
                try:
                    account = store.create_account(token, email, business,
                                                   generate_password_hash(request.form["password"]))
                except sqlite3.IntegrityError:
                    problem = "That email already has an account. Sign in instead."
                else:
                    if account is None:
                        return render_template("dead_link.html"), 404
                    sign_in(store.get_account(account))
                    flash(f"Welcome, {business}. Connect an account to start.")
                    return redirect(url_for("home"))
        return render_template("join.html", problem=problem, business=business, email=email,
                               min_password=MIN_PASSWORD)

    @app.route("/reset/<token>", methods=["GET", "POST"])
    def reset(token):
        if not store.link_is_good("reset", token):
            return render_template("dead_link.html"), 404
        problem = None
        if request.method == "POST":
            problem = password_problem()
            if not problem:
                if not store.reset_password(token, generate_password_hash(request.form["password"])):
                    return render_template("dead_link.html"), 404
                session.clear()
                flash("Password changed. Sign in with the new one.")
                return redirect(url_for("login"))
        return render_template("reset.html", problem=problem, min_password=MIN_PASSWORD)

    # ---- leaving ---------------------------------------------------------
    @app.route("/account/delete", methods=["GET", "POST"])
    @login_required
    def delete_account():
        if g.is_owner:
            abort(404)
        if request.method == "POST":
            saved = g.account["password_hash"]
            if attempt(g.account["email"], lambda: check_password_hash(
                    saved, request.form.get("password", ""))):
                store.delete_account(g.account["id"])
                session.clear()
                flash("Your account and everything stored with it are deleted.")
                return redirect(url_for("landing"))
        return render_template("delete_account.html")

    # ---- the owner's customer list ---------------------------------------
    @app.get("/customers")
    @owner_required
    def customers():
        return render_template("customers.html", customers=store.list_customers(), link=None)

    @app.post("/customers/invite")
    @owner_required
    def invite():
        token = store.create_link("invite", INVITE_TTL)
        return render_template("customers.html", customers=store.list_customers(),
                               link=f"{cfg.base_url}{url_for('join', token=token)}",
                               note="Invite link. It works once, for 14 days.")

    @app.post("/customers/<int:account>/reset")
    @owner_required
    def reset_link(account):
        customer = store.get_account(account)
        if customer is None or account == OWNER_ID:
            abort(404)
        token = store.create_link("reset", RESET_TTL, reset_account=account)
        return render_template("customers.html", customers=store.list_customers(),
                               link=f"{cfg.base_url}{url_for('reset', token=token)}",
                               note=f"New password link for {customer['business']}. It works once, for 24 hours.")

    # ---- home ----------------------------------------------------------
    @app.get("/hub")
    @login_required
    def home():
        after = session.pop("next", None)
        if after and after.startswith("/oauth/authorize?"):
            return redirect(after)  # an assistant was waiting for this sign-in
        connections = labelled_connections()
        broadcasts = store.list_broadcasts(g.account["id"], limit=30)
        posts = store.list_posts(g.account["id"])
        for post in posts:
            post["label"] = NETWORKS[post["provider"]].LABEL
        return render_template(
            "home.html", connections=connections, posts=posts,
            scheduled=sorted((b for b in broadcasts if b["sent"] == 0 and b["send_at"]), key=lambda b: b["send_at"]),
            drafts=[b for b in broadcasts if b["sent"] == 0 and not b["send_at"]],
            recent=[b for b in broadcasts if b["sent"]][:10],
            can_compose=any(c["provider"] != tiktok.NAME for c in connections))

    def labelled_connections():
        connections = store.list_connections(g.account["id"])
        for conn in connections:
            conn["label"] = NETWORKS[conn["provider"]].LABEL
        return connections

    @app.get("/hub/profiles")
    @login_required
    def profiles():
        sign_ins = [{
            "name": name, "label": module.LABEL, "configured": module.configured(cfg),
            "callback": cfg.callback_url(name),
        } for name, module in SIGN_INS.items() if may_connect(name)]
        return render_template("profiles.html", sign_ins=sign_ins, connections=labelled_connections(),
                               now=int(time.time()))

    @app.get("/hub/insights")
    @login_required
    def insights():
        counts = store.delivery_counts(g.account["id"])
        for row in counts:
            row["label"] = NETWORKS[row["provider"]].LABEL
        checks, now = store.list_checks(g.account["id"]), int(time.time())
        readable = [c for c in labelled_connections() if c["provider"] in RESULT_NETWORKS]
        for conn in readable:
            check = checks.get((conn["provider"], conn["account_id"])) or {}
            conn["checked"] = show_when(check["checked_at"]) if check else None
            conn["note"] = check.get("note", "")
        posts = results_of(g.account["id"])
        return render_template("insights.html", counts=counts, posts=posts, readable=readable,
                               sent=sum(row["sent"] for row in counts), failed=sum(row["failed"] for row in counts),
                               profiles=len(store.list_connections(g.account["id"])))

    @app.post("/hub/insights/check")
    @login_required
    def check_results():
        """Read the numbers now. X is left to its daily read, because X bills each one."""
        owner, now, read = g.account["id"], int(time.time()), 0
        for conn in store.list_connections(owner):
            if conn["provider"] not in RESULT_NETWORKS:
                continue
            last = store.last_check(owner, conn["provider"], conn["account_id"])
            gap = RESULTS_EVERY if conn["provider"] == "x" else CHECK_NOW_GAP
            if last and now - last["checked_at"] < gap:
                continue
            collect(owner, conn["provider"], conn["account_id"])
            read += 1
        flash(f"Read the numbers for {read} profile{'' if read == 1 else 's'}." if read
              else "The numbers are already fresh. X is read once a day because X charges for each read.")
        return redirect(url_for("insights"))

    @app.post("/hub/insights/label/<provider>/<account_id>/<remote_id>")
    @login_required
    def label_result(provider, account_id, remote_id):
        if not store.set_labels(g.account["id"], provider, account_id, remote_id,
                                clean_labels(request.form.get("labels", ""))):
            abort(404)
        return redirect(url_for("insights"))

    @app.get("/hub/settings")
    @login_required
    def settings():
        return render_template("settings.html", now=int(time.time()), mcp_url=f"{cfg.base_url}/mcp",
                               assistants=store.list_grants(g.account["id"]))

    # ---- connect an account -------------------------------------------
    @app.post("/connect/<name>")
    @login_required
    def connect(name):
        module = SIGN_INS.get(name)
        if module is None or not may_connect(name):
            abort(404)
        if not module.configured(cfg):
            flash(f"{module.LABEL} has no app keys on the server yet.")
            return redirect(url_for("profiles"))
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
        if module is None or not may_connect(name):
            abort(404)
        if (not pending or pending["name"] != name
                or time.time() - pending["at"] > STATE_TTL
                or not hmac.compare_digest(pending["state"], request.args.get("state", ""))):
            flash("That sign-in could not be matched to a request from this hub. Start again.")
            return redirect(url_for("profiles"))
        if request.args.get("error") or not request.args.get("code"):
            flash(f"{module.LABEL} sign-in was cancelled or refused.")
            return redirect(url_for("profiles"))
        try:
            connections = module.finish(cfg, request.args["code"], pending["verifier"], session=http)
        except ProviderError as exc:
            flash(str(exc))
            return redirect(url_for("profiles"))
        for conn in connections:
            store.save_connection(g.account["id"], conn["provider"], conn["account_id"],
                                  conn["account_name"], conn["secrets"], conn["expires_at"])
        names = ", ".join(c["account_name"] for c in connections)
        flash(f"Connected: {names}.")
        return redirect(url_for("profiles"))

    @app.post("/disconnect/<provider>/<account_id>")
    @login_required
    def disconnect(provider, account_id):
        store.delete_connection(g.account["id"], provider, account_id)
        flash("Removed from the hub. To fully revoke access, also remove the app in that network's settings.")
        return redirect(url_for("profiles"))

    # ---- one post to several profiles: write, review, publish, results ---
    def check_post(text, image_url, targets):
        """Return what stops this post going to these profiles, or None."""
        if not targets:
            return "Choose at least one profile."
        if len(targets) > MAX_TARGETS:
            return f"Choose up to {MAX_TARGETS} profiles for one post."
        if not text:
            return "Write something first."
        if image_url and not image_url.startswith("https://"):
            return "The picture address must start with https://."
        for target in targets:
            network = NETWORKS[target["provider"]]
            words = target.get("text") or text
            if len(words) > network.MAX_CHARS:
                return (f"{network.LABEL} allows {network.MAX_CHARS} characters. This is {len(words)}."
                        f" Shorten it, or leave {target['account_name']} out.")
            if target["provider"] in NEEDS_PICTURE and not image_url:
                return (f"{network.LABEL} posts need a picture. Give the public web address of a JPEG,"
                        f" or leave {target['account_name']} out.")
        return None

    zone = ZoneInfo(cfg.timezone)

    def parse_when(value):
        """Read a date and time typed in the hub's time zone. Returns seconds, or raises ValueError."""
        try:
            moment = datetime.fromisoformat(value.strip())
        except ValueError:
            raise ValueError("That date and time could not be read.") from None
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=zone)
        at = int(moment.timestamp())
        if at < time.time() + 60:
            raise ValueError("Pick a time at least a minute from now.")
        if at > time.time() + 366 * 86400:
            raise ValueError("Pick a time within the next year.")
        return at

    def show_when(at):
        moment = datetime.fromtimestamp(at, zone)
        return f"{moment:%a %b} {moment.day}, {moment.year} at {moment.hour % 12 or 12}:{moment:%M %p %Z}"

    app.jinja_env.filters["when"] = show_when

    def deliver(broadcast, delivery):
        """Send one claimed delivery and record how it ended. Never raises."""
        owner = delivery["owner"]
        provider, account_id = delivery["provider"], delivery["account_id"]
        network = NETWORKS.get(provider)
        text = delivery.get("text") or broadcast["text"]
        try:
            if network is None or store.get_connection(owner, provider, account_id) is None:
                raise ProviderError("This profile is no longer connected. Connect it again, then retry.")
            network, conn = load_connection(provider, account_id, owner)
            picture = None if provider in TEXT_ONLY else (broadcast["image_url"] or None)
            remote_id = network.post_text(cfg, conn, text, picture, session=http)
        except ProviderError as exc:
            store.finish_delivery(owner, delivery["id"], error=str(exc))
        except Exception as exc:  # a bug in one network must not stop the others
            app.logger.exception("Delivery %s failed unexpectedly", delivery["id"])
            store.finish_delivery(owner, delivery["id"],
                                  error=f"The hub hit an unexpected problem ({type(exc).__name__}).")
        else:
            store.finish_delivery(owner, delivery["id"], remote_id=remote_id)
            store.record_post(owner, provider, account_id, remote_id, text)

    def send_due():
        """Send every scheduled delivery whose time has come. Returns how many it took."""
        now, taken = int(time.time()), 0
        for due in store.due_deliveries(now):
            claimed = store.claim_delivery(due["owner"], due["id"])
            if claimed is None:
                continue  # someone pressed Publish now, or another look got there first
            taken += 1
            if now - due["send_at"] > LATE_LIMIT:
                store.finish_delivery(due["owner"], due["id"], error=(
                    "The hub was not running at the scheduled time, so this was not sent."
                    " Press Try again to send it now."))
                continue
            deliver(store.get_broadcast(due["owner"], due["broadcast"]), claimed)
        return taken

    app.extensions["hub_send_due"] = send_due

    # ---- results: read each post's numbers back from its network ---------
    def collect(owner, provider, account_id):
        """Read one profile's recent posts and save their numbers. Never raises. Returns a note."""
        now = int(time.time())
        try:
            if store.get_connection(owner, provider, account_id) is None:
                return "This profile is no longer connected."
            network, conn = load_connection(provider, account_id, owner)
            posts, note = network.read_results(cfg, conn, now - RESULTS_WINDOW, session=http)
        except ProviderError as exc:
            note = f"Could not read results. {exc}"
            store.mark_checked(owner, provider, account_id, note, now)
        except Exception as exc:  # one network's surprise must not stop the others
            app.logger.exception("Reading results for %s %s failed unexpectedly", provider, account_id)
            note = f"The hub hit an unexpected problem ({type(exc).__name__})."
            store.mark_checked(owner, provider, account_id, note, now)
        else:
            store.save_results(owner, provider, account_id, posts, note, now)
        return note

    def collect_due():
        """Read every profile whose numbers are a day old. Returns how many it read."""
        due = store.connections_to_check(RESULT_NETWORKS, int(time.time()) - RESULTS_EVERY)
        for conn in due:
            collect(conn["owner"], conn["provider"], conn["account_id"])
        return len(due)

    app.extensions["hub_collect_due"] = collect_due

    def clean_labels(raw):
        seen = []
        for part in str(raw).replace("\n", ",").split(","):
            label = " ".join(part.split()).lower()[:MAX_LABEL]
            if label and label not in seen:
                seen.append(label)
        return ", ".join(seen[:MAX_LABELS])

    def results_of(owner):
        """This account's measured posts, newest first, each compared with its profile's usual."""
        posts = store.list_results(owner)
        views = {}
        for post in posts:
            if post["numbers"].get("views"):
                views.setdefault((post["provider"], post["account_id"]), []).append(post["numbers"]["views"])
        for post in posts:
            post["label"] = NETWORKS[post["provider"]].LABEL
            post["account_name"] = post["account_name"] or "a removed profile"
            post["shown"] = [(words, post["numbers"][name]) for name, words in NUMBER_WORDS
                             if name in post["numbers"]]
            if "avg_watch_ms" in post["numbers"]:
                post["shown"].append(("seconds watched on average", round(post["numbers"]["avg_watch_ms"] / 1000, 1)))
            same = sorted(views.get((post["provider"], post["account_id"]), []))
            usual = same[len(same) // 2] if len(same) >= USUAL_NEEDS else None
            mine = post["numbers"].get("views")
            post["against_usual"] = round(mine / usual, 1) if usual and mine is not None else None
        return posts

    cfg_every = 0.2 if app.testing or http is not None else SCHEDULER_EVERY

    def scheduler_loop():
        next_look = time.time() + 60
        while True:
            try:
                send_due()
                if time.time() >= next_look:
                    next_look = time.time() + RESULTS_LOOK
                    collect_due()
            except Exception:
                app.logger.exception("The scheduler hit a problem and will look again")
            time.sleep(cfg_every)

    if cfg.scheduler:
        threading.Thread(target=scheduler_loop, name="hub-scheduler", daemon=True).start()

    @app.route("/compose", methods=["GET", "POST"])
    @login_required
    def compose_many():
        profiles = [c for c in store.list_connections(g.account["id"]) if c["provider"] != tiktok.NAME]
        for conn in profiles:
            conn["label"] = NETWORKS[conn["provider"]].LABEL
            conn["key"] = f"{conn['provider']}:{conn['account_id']}"
        chosen = set(request.form.getlist("to"))
        targets = [c for c in profiles if c["key"] in chosen]
        for conn in profiles:
            conn["text"] = request.form.get(f"caption:{conn['key']}", "").strip()
        text = request.form.get("text", "").strip()
        image_url = request.form.get("image_url", "").strip()
        when = request.form.get("when", "").strip()
        step = request.form.get("step", "write")
        problem, ticket, send_at = None, request.form.get("ticket", ""), None
        if request.method == "POST":
            problem = check_post(text, image_url, targets)
            if not problem and when:
                try:
                    send_at = parse_when(when)
                except ValueError as exc:
                    problem = str(exc)
            if problem:
                step = "write"
            elif step == "publish" and re.fullmatch(r"[\w-]{20,64}", ticket):
                broadcast, created = store.create_broadcast(g.account["id"], ticket, text, image_url,
                                                            targets, send_at)
                if created and send_at is None:
                    saved = store.get_broadcast(g.account["id"], broadcast)
                    for delivery in saved["deliveries"]:
                        claimed = store.claim_delivery(g.account["id"], delivery["id"])
                        if claimed:
                            deliver(saved, claimed)
                return redirect(url_for("sent", broadcast=broadcast))
            elif step == "edit":
                step = "write"
            else:
                step, ticket = "review", secrets.token_urlsafe(24)
        skipped = [t for t in targets if image_url and t["provider"] in TEXT_ONLY]
        return render_template("compose_many.html", profiles=profiles, chosen=chosen, targets=targets,
                               text=text, image_url=image_url, step=step, problem=problem,
                               ticket=ticket, skipped=skipped, when=when, send_at=send_at,
                               zone_name=cfg.timezone.split("/")[-1].replace("_", " "),
                               has_x=any(t["provider"] == "x" for t in (targets or profiles)))

    @app.get("/sent/<int:broadcast>")
    @login_required
    def sent(broadcast):
        found = store.get_broadcast(g.account["id"], broadcast)
        if found is None:
            abort(404)
        now = int(time.time())
        for delivery in found["deliveries"]:
            network = NETWORKS.get(delivery["provider"])
            delivery["label"] = network.LABEL if network else delivery["provider"]
            delivery["stuck"] = (delivery["status"] == SENDING
                                 and now - delivery["updated_at"] > STUCK_AFTER)
        return render_template("sent.html", broadcast=found,
                               done=sum(d["status"] == "sent" for d in found["deliveries"]),
                               waiting=sum(d["status"] in (PENDING, FAILED) for d in found["deliveries"]),
                               untouched=all(d["status"] in (PENDING, FAILED) for d in found["deliveries"]))

    @app.post("/sent/<int:broadcast>/publish")
    @login_required
    def publish_rest(broadcast):
        """Send every profile of this post that has not been sent. Used for an assistant's draft."""
        found = store.get_broadcast(g.account["id"], broadcast)
        if found is None:
            abort(404)
        for delivery in found["deliveries"]:
            if delivery["status"] in (PENDING, FAILED):
                claimed = store.claim_delivery(g.account["id"], delivery["id"])
                if claimed:
                    deliver(found, claimed)
        return redirect(url_for("sent", broadcast=broadcast))

    @app.post("/sent/<int:broadcast>/discard")
    @login_required
    def discard(broadcast):
        if store.get_broadcast(g.account["id"], broadcast) is None:
            abort(404)
        if store.discard_broadcast(g.account["id"], broadcast):
            flash("Discarded. Nothing was sent.")
            return redirect(url_for("home"))
        flash("This one has already gone to a profile, so it stays in the list.")
        return redirect(url_for("sent", broadcast=broadcast))

    @app.post("/sent/<int:broadcast>/retry/<int:delivery>")
    @login_required
    def retry(broadcast, delivery):
        found = store.get_broadcast(g.account["id"], broadcast)
        if found is None or delivery not in [d["id"] for d in found["deliveries"]]:
            abort(404)
        # A delivery stuck mid-send is only taken when the person ticked that they checked.
        checked = request.form.get("checked") == "yes"
        claimed = store.claim_delivery(g.account["id"], delivery,
                                       allow_stuck_before=int(time.time()) - STUCK_AFTER if checked else None)
        if claimed is None:
            flash("That one is already sent or being sent. Nothing was sent again.")
        else:
            deliver(found, claimed)
        return redirect(url_for("sent", broadcast=broadcast))

    assistant.install(app, store, cfg, check_post=check_post, deliver=deliver,
                      text_only=TEXT_ONLY, needs_picture=NEEDS_PICTURE,
                      parse_when=parse_when, show_when=show_when,
                      results_of=results_of, clean_labels=clean_labels)

    # ---- test post: write, review, then publish ------------------------
    @app.route("/post/<provider>/<account_id>", methods=["GET", "POST"])
    @login_required
    def compose(provider, account_id):
        if provider == tiktok.NAME:
            return redirect(url_for("tiktok_draft", account_id=account_id))
        network = NETWORKS.get(provider)
        conn = store.get_connection(g.account["id"], provider, account_id) if network else None
        if conn is None:
            abort(404)
        text = request.form.get("text", "").strip()
        image_url = "" if provider in TEXT_ONLY else request.form.get("image_url", "").strip()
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
                    store.record_post(g.account["id"], provider, account_id, remote_id, text)
                    flash(f"Published to {network.LABEL} as {conn['account_name']}.")
                    return redirect(url_for("home"))
            else:
                step = "review"
        return render_template("compose.html", network=network, conn=conn, text=text,
                               image_url=image_url, step=step, problem=problem,
                               provider=provider, text_only=provider in TEXT_ONLY)

    # ---- TikTok: send a video to the account's drafts -------------------
    @app.route("/tiktok/<account_id>", methods=["GET", "POST"])
    @login_required
    def tiktok_draft(account_id):
        conn = store.get_connection(g.account["id"], tiktok.NAME, account_id)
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
                    store.record_post(g.account["id"], tiktok.NAME, account_id, publish_id, f"Video draft: {name}")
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
        if provider in NO_REPLIES or (provider != "x" and not remote_id):
            abort(404)
        network = NETWORKS.get(provider)
        conn = store.get_connection(g.account["id"], provider, account_id) if network else None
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
