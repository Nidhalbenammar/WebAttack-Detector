import json
import logging
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

from bson import ObjectId
from flask import Flask, Response, jsonify, redirect, render_template, request, session, url_for
from pymongo import MongoClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.security import check_password_hash, generate_password_hash

from train_detector import MONGO_DB, MONGO_URI, load_classifier, predict_payload


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
app.secret_key = "local-development-only-change-this"

model, model_statistics = load_classifier()
mongo_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
detection_collection = mongo_client[MONGO_DB]["webattack_detections"]

DATABASE_URL = (
    "mysql+pymysql://root:@127.0.0.1:3306/blog_target"
    "?charset=utf8mb4"
)
db_engine = create_engine(DATABASE_URL, pool_pre_ping=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [DETECTION] %(message)s",
)
logger = logging.getLogger("webattack.target")

SENSITIVE_FIELDS = {"password", "passwd", "pass", "token", "authorization"}


def init_database():
    statements = [
        """
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(100) NOT NULL UNIQUE,
            email VARCHAR(255) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            display_name VARCHAR(100) NOT NULL,
            created_at DATETIME NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """,
        """
        CREATE TABLE IF NOT EXISTS posts (
            id INT AUTO_INCREMENT PRIMARY KEY,
            slug VARCHAR(150) NOT NULL UNIQUE,
            title VARCHAR(255) NOT NULL,
            category VARCHAR(100) NOT NULL,
            summary VARCHAR(500) NOT NULL,
            body TEXT NOT NULL,
            author_id INT NOT NULL,
            published_at DATETIME NOT NULL,
            FOREIGN KEY (author_id) REFERENCES users(id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """,
        """
        CREATE TABLE IF NOT EXISTS comments (
            id INT AUTO_INCREMENT PRIMARY KEY,
            post_id INT NOT NULL,
            user_id INT NULL,
            author_name VARCHAR(100) NOT NULL,
            body TEXT NOT NULL,
            created_at DATETIME NOT NULL,
            FOREIGN KEY (post_id) REFERENCES posts(id),
            FOREIGN KEY (user_id) REFERENCES users(id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """,
    ]
    with db_engine.begin() as connection:
        for statement in statements:
            connection.execute(text(statement))

        user_count = connection.execute(text("SELECT COUNT(*) FROM users")).scalar()
        if user_count == 0:
            password_hash = generate_password_hash("password")
            connection.execute(
                text(
                    """
                    INSERT INTO users
                    (username, email, password_hash, display_name, created_at)
                    VALUES (:username, :email, :password_hash, :display_name, :created_at)
                    """
                ),
                [
                    {
                        "username": "maya",
                        "email": "maya@example.com",
                        "password_hash": password_hash,
                        "display_name": "Maya Chen",
                        "created_at": datetime(2026, 12, 1),
                    },
                    {
                        "username": "jordan",
                        "email": "jordan@example.com",
                        "password_hash": password_hash,
                        "display_name": "Jordan Lee",
                        "created_at": datetime(2026, 12, 1),
                    },
                ],
            )

        post_count = connection.execute(text("SELECT COUNT(*) FROM posts")).scalar()
        if post_count == 0:
            maya_id = connection.execute(
                text("SELECT id FROM users WHERE username = 'maya'")
            ).scalar()
            jordan_id = connection.execute(
                text("SELECT id FROM users WHERE username = 'jordan'")
            ).scalar()
            connection.execute(
                text(
                    """
                    INSERT INTO posts
                    (slug, title, category, summary, body, author_id, published_at)
                    VALUES
                    (:slug, :title, :category, :summary, :body, :author_id, :published_at)
                    """
                ),
                [
                    {
                        "slug": "building-better-apis",
                        "title": "Building Better APIs",
                        "category": "Development",
                        "summary": "A practical guide to clear endpoints, useful errors, and predictable data.",
                        "body": "Good APIs begin with consistent resource names and a clear contract. Keep responses predictable, document edge cases, and return useful errors.",
                        "author_id": maya_id,
                        "published_at": datetime(2026, 12, 16),
                    },
                    {
                        "slug": "morning-routines",
                        "title": "Small Morning Routines That Make a Difference",
                        "category": "Lifestyle",
                        "summary": "Simple habits that help start a focused and productive day.",
                        "body": "A calm morning does not require an elaborate plan. A glass of water, a short walk, and a few priorities can be enough.",
                        "author_id": jordan_id,
                        "published_at": datetime(2026, 12, 14),
                    },
                    {
                        "slug": "remote-work-tools",
                        "title": "Tools That Improve Remote Collaboration",
                        "category": "Technology",
                        "summary": "The communication and planning tools teams use to stay aligned.",
                        "body": "Effective remote work depends on explicit ownership and asynchronous updates. Choose tools that reduce friction instead of creating more work.",
                        "author_id": maya_id,
                        "published_at": datetime(2026, 12, 10),
                    },
                ],
            )


def flatten_json(value, prefix=""):
    values = []
    if isinstance(value, dict):
        for key, item in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            values.extend(flatten_json(item, name))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            values.extend(flatten_json(item, f"{prefix}[{index}]"))
    elif value is not None:
        values.append((prefix or "value", str(value)))
    return values


def record_detection(payload, source, field_name, redact=False, endpoint=None, http_method=None):
    if not payload:
        return None

    if redact:
        stored_payload = "[REDACTED]"
        model_payload = payload
    else:
        stored_payload = payload
        model_payload = payload

    result = predict_payload(model, model_payload)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "field_name": field_name,
        "payload": stored_payload,
        "endpoint": endpoint,
        "http_method": http_method,
        **result,
    }

    logger.info(
        "source=%s field=%s prediction=%s/%s confidence=%.2f payload=%r",
        source,
        field_name,
        result["attack_type"],
        result["sub_attack_type"],
        result["confidence"],
        stored_payload,
    )

    try:
        inserted = detection_collection.insert_one(dict(record))
        record["_id"] = str(inserted.inserted_id)
    except Exception as error:
        record["_id"] = ""
        app.logger.warning("Could not save detection to MongoDB: %s", error)

    return record


@app.before_request
def capture_http_values():
    if request.endpoint in {
        "api_detect",
        "api_traffic",
        "dashboard",
        "api_dashboard",
        "api_events",
        "api_event_detail",
        "api_stream",
        "api_health",
        "static",
    }:
        return

    endpoint = request.path
    method = request.method
    for key, value in request.args.items():
        record_detection(value, f"http:{method}", key, endpoint=endpoint, http_method=method)

    for key, value in request.form.items():
        redact = key.lower() in SENSITIVE_FIELDS
        record_detection(value, f"http:{method}", key, redact=redact, endpoint=endpoint, http_method=method)

    if request.is_json:
        for key, value in flatten_json(request.get_json(silent=True) or {}):
            redact = key.rsplit(".", 1)[-1].lower() in SENSITIVE_FIELDS
            record_detection(value, f"http:{method}", key, redact=redact, endpoint=endpoint, http_method=method)


@app.route("/", methods=["GET"])
def index():
    query = request.args.get("q", "").strip()
    try:
        with db_engine.connect() as connection:
            if query:
                rows = connection.execute(
                    text(
                        """
                        SELECT p.slug, p.title, p.category, p.summary, p.body,
                               u.display_name AS author, p.published_at
                        FROM posts p
                        JOIN users u ON u.id = p.author_id
                        WHERE p.title LIKE :query
                           OR p.summary LIKE :query
                           OR p.body LIKE :query
                        ORDER BY p.published_at DESC
                        """
                    ),
                    {"query": f"%{query}%"},
                ).mappings()
            else:
                rows = connection.execute(
                    text(
                        """
                        SELECT p.slug, p.title, p.category, p.summary, p.body,
                               u.display_name AS author, p.published_at
                        FROM posts p
                        JOIN users u ON u.id = p.author_id
                        ORDER BY p.published_at DESC
                        """
                    )
                ).mappings()
            posts = [dict(row) for row in rows]
    except SQLAlchemyError as error:
        logger.warning("Blog index DB error: %s", error)
        posts = []
        return render_template("target/index.html", posts=posts, query=query, db_error="The blog database is currently unavailable. Please check the MySQL connection.")

    return render_template("target/index.html", posts=posts, query=query)


@app.route("/post/<slug>", methods=["GET", "POST"])
def post_detail(slug):
    try:
        with db_engine.connect() as connection:
            post = connection.execute(
                text(
                    """
                    SELECT p.id, p.slug, p.title, p.category, p.summary, p.body,
                           u.display_name AS author, p.published_at
                    FROM posts p
                    JOIN users u ON u.id = p.author_id
                    WHERE p.slug = :slug
                    """
                ),
                {"slug": slug},
            ).mappings().first()

            if post is None:
                return render_template("target/404.html"), 404

            if request.method == "POST":
                author_name = request.form.get("name", "").strip()
                body = request.form.get("comment", "").strip()
                if author_name and body:
                    connection.execute(
                        text(
                            """
                            INSERT INTO comments
                            (post_id, user_id, author_name, body, created_at)
                            VALUES (:post_id, :user_id, :author_name, :body, :created_at)
                            """
                        ),
                        {
                            "post_id": post["id"],
                            "user_id": session.get("user_id"),
                            "author_name": author_name,
                            "body": body,
                            "created_at": datetime.now(timezone.utc).replace(tzinfo=None),
                        },
                    )
                    connection.commit()

            comments = connection.execute(
                text(
                    """
                    SELECT author_name, body, created_at
                    FROM comments
                    WHERE post_id = :post_id
                    ORDER BY created_at DESC
                    """
                ),
                {"post_id": post["id"]},
            ).mappings()
            comment_rows = [dict(row) for row in comments]
    except SQLAlchemyError as error:
        logger.warning("Blog post DB error: %s", error)
        return render_template("target/404.html"), 503

    return render_template(
        "target/post.html",
        post=dict(post),
        comments=comment_rows,
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        try:
            with db_engine.connect() as connection:
                user = connection.execute(
                    text(
                        """
                        SELECT id, username, password_hash, display_name
                        FROM users
                        WHERE username = :username OR email = :username
                        """
                    ),
                    {"username": username},
                ).mappings().first()
        except SQLAlchemyError as error:
            logger.warning("Login DB error: %s", error)
            return render_template("target/login.html", message="Database unavailable. Please try again later.")

        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["display_name"] = user["display_name"]
            return redirect(url_for("index"))
        message = "Invalid username or password."

    return render_template("target/login.html", message=message)


@app.route("/register", methods=["GET", "POST"])
def register():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        display_name = request.form.get("display_name", "").strip()
        password = request.form.get("password", "")
        if username and email and display_name and password:
            try:
                with db_engine.begin() as connection:
                    connection.execute(
                        text(
                            """
                            INSERT INTO users
                            (username, email, password_hash, display_name, created_at)
                            VALUES (:username, :email, :password_hash, :display_name, :created_at)
                            """
                        ),
                        {
                            "username": username,
                            "email": email,
                            "password_hash": generate_password_hash(password),
                            "display_name": display_name,
                            "created_at": datetime.now(timezone.utc).replace(tzinfo=None),
                        },
                    )
                message = "Account created. You can now sign in."
            except SQLAlchemyError:
                message = "That username or email is already in use."
        else:
            message = "All fields are required."
    return render_template("target/register.html", message=message)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/about")
def about():
    return render_template("target/about.html")


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard/dashboard.html")


def _utcnow():
    return datetime.now(timezone.utc)


def _parse_iso(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _safe_float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _record_public(record, include_payload=True):
    payload = record.get("payload", "")
    source = str(record.get("source", "unknown") or "unknown")
    method = record.get("http_method")
    if not method and source.startswith("http:"):
        method = source.split(":", 1)[1]
    endpoint = record.get("endpoint")
    item = {
        "id": str(record.get("_id", "")),
        "timestamp": record.get("timestamp"),
        "source": source,
        "field_name": record.get("field_name", "") or "",
        "attack_type": record.get("attack_type", "UNKNOWN") or "UNKNOWN",
        "sub_attack_type": record.get("sub_attack_type", "UNKNOWN") or "UNKNOWN",
        "confidence": _safe_float(record.get("confidence"), 0.0),
        "http_method": method or (source if not source.startswith("http:") else source.replace("http:", "")),
        "endpoint": endpoint or record.get("field_name", "") or "",
    }
    if include_payload:
        item["payload"] = "" if payload is None else str(payload)
    return item


def _detection_match(filters):
    match = {}
    attack_type = (filters.get("attack_type") or "").strip().upper()
    subtype = (filters.get("sub_attack_type") or filters.get("subtype") or "").strip().upper()
    source = (filters.get("source") or "").strip()
    field_name = (filters.get("field_name") or "").strip()
    search = (filters.get("q") or filters.get("search") or "").strip()
    malicious_only = str(filters.get("malicious_only") or "").lower() in {"1", "true", "yes"}

    if attack_type and attack_type != "ALL":
        match["attack_type"] = attack_type
    if subtype and subtype != "ALL":
        match["sub_attack_type"] = subtype
    if source:
        match["source"] = {"$regex": source, "$options": "i"}
    if field_name:
        match["field_name"] = {"$regex": field_name, "$options": "i"}
    if malicious_only:
        match["attack_type"] = {"$ne": "BENIGN"}
    if search:
        regex = {"$regex": search, "$options": "i"}
        match["$or"] = [
            {"payload": regex},
            {"field_name": regex},
            {"source": regex},
            {"attack_type": regex},
            {"sub_attack_type": regex},
        ]

    start = _parse_iso(filters.get("start"))
    end = _parse_iso(filters.get("end"))
    window = (filters.get("window") or "").strip().lower()
    if not start and window:
        minutes = {"15m": 15, "1h": 60, "24h": 1440, "7d": 10080}.get(window)
        if minutes:
            start = _utcnow() - timedelta(minutes=minutes)
    if start or end:
        ts = {}
        if start:
            ts["$gte"] = start.isoformat()
        if end:
            ts["$lte"] = end.isoformat()
        match["timestamp"] = ts

    min_conf = filters.get("min_confidence")
    max_conf = filters.get("max_confidence")
    if min_conf not in (None, "") or max_conf not in (None, ""):
        conf = {}
        if min_conf not in (None, ""):
            conf["$gte"] = _safe_float(min_conf, 0.0)
        if max_conf not in (None, ""):
            conf["$lte"] = _safe_float(max_conf, 1.0)
        match["confidence"] = conf
    return match


def _serialize_records(records, include_payload=True):
    return [_record_public(r, include_payload=include_payload) for r in records]


def _build_dashboard_payload(filters):
    limit = max(1, min(int(filters.get("limit", 300) or 300), 1000))
    match = _detection_match(filters)
    projection = {
        "_id": 1,
        "timestamp": 1,
        "source": 1,
        "field_name": 1,
        "payload": 1,
        "attack_type": 1,
        "sub_attack_type": 1,
        "confidence": 1,
        "endpoint": 1,
        "http_method": 1,
    }
    records = list(
        detection_collection.find(match, projection).sort("timestamp", -1).limit(limit)
    )
    records = _serialize_records(records)

    attack_counts = Counter(record.get("attack_type", "UNKNOWN") for record in records)
    subtype_counts = Counter(record.get("sub_attack_type", "UNKNOWN") for record in records)
    source_counts = Counter(record.get("source", "unknown") for record in records)
    field_counts = Counter((record.get("field_name") or "unknown") for record in records)
    endpoint_counts = Counter((record.get("endpoint") or record.get("field_name") or "unknown") for record in records)

    malicious = sum(count for attack, count in attack_counts.items() if attack != "BENIGN")
    confidences = [_safe_float(record.get("confidence"), 0.0) for record in records]

    now = _utcnow()
    window = (filters.get("window") or "24h").lower()
    bucket_minutes = 60
    bucket_count = 24
    if window == "15m":
        bucket_minutes, bucket_count = 1, 15
    elif window == "1h":
        bucket_minutes, bucket_count = 5, 12
    elif window == "7d":
        bucket_minutes, bucket_count = 360, 28
    hourly = []
    for i in range(bucket_count - 1, -1, -1):
        start = now - timedelta(minutes=bucket_minutes * (i + 1))
        end = now - timedelta(minutes=bucket_minutes * i)
        total = 0
        malicious_count = 0
        benign_count = 0
        for record in records:
            ts = _parse_iso(record.get("timestamp"))
            if ts is None or not (start <= ts < end):
                continue
            total += 1
            if record.get("attack_type") == "BENIGN":
                benign_count += 1
            else:
                malicious_count += 1
        label = start.strftime("%H:%M") if bucket_minutes < 60 else start.strftime("%d %b %H:%M" if window == "7d" else "%H:00")
        hourly.append({"hour": label, "count": total, "malicious": malicious_count, "benign": benign_count})

    return {
        "records": records,
        "summary": {
            "total": len(records),
            "malicious": malicious,
            "benign": attack_counts.get("BENIGN", 0),
            "average_confidence": (sum(confidences) / len(confidences) if confidences else 0),
            "unique_subtypes": len(subtype_counts),
            "critical": sum(1 for r in records if r.get("attack_type") != "BENIGN" and _safe_float(r.get("confidence")) >= 0.9),
        },
        "attack_counts": dict(sorted(attack_counts.items())),
        "subtype_counts": dict(sorted(subtype_counts.items())),
        "source_counts": dict(sorted(source_counts.items())),
        "field_counts": dict(sorted(field_counts.items(), key=lambda x: x[1], reverse=True)[:10]),
        "hourly": hourly,
        "model": model_statistics,
        "server_time": now.isoformat(),
        "filters": {"window": window, "limit": limit},
    }


@app.route("/api/dashboard")
def api_dashboard():
    return jsonify(_build_dashboard_payload(request.args))


def _event_query_args(args):
    return {
        "window": args.get("window", ""),
        "start": args.get("start", ""),
        "end": args.get("end", ""),
        "attack_type": args.get("attack_type", ""),
        "sub_attack_type": args.get("sub_attack_type", args.get("subtype", "")),
        "source": args.get("source", ""),
        "field_name": args.get("field_name", ""),
        "q": args.get("q", args.get("search", "")),
        "min_confidence": args.get("min_confidence", ""),
        "max_confidence": args.get("max_confidence", ""),
        "malicious_only": args.get("malicious_only", ""),
    }


@app.route("/api/events")
def api_events():
    filters = _event_query_args(request.args)
    match = _detection_match(filters)
    page = max(1, request.args.get("page", 1, type=int))
    page_size = max(1, min(request.args.get("page_size", 25, type=int), 100))
    sort = (request.args.get("sort") or "newest").lower()
    sort_spec = [("timestamp", -1), ("_id", -1)] if sort != "oldest" else [("timestamp", 1), ("_id", 1)]

    total = detection_collection.count_documents(match)
    cursor = (
        detection_collection.find(match)
        .sort(sort_spec)
        .skip((page - 1) * page_size)
        .limit(page_size)
    )
    items = _serialize_records(list(cursor))
    return jsonify({
        "items": items,
        "page": page,
        "page_size": page_size,
        "total": total,
        "total_pages": max(1, (total + page_size - 1) // page_size),
        "sort": sort,
        "filters": filters,
    })


@app.route("/api/events/<event_id>")
def api_event_detail(event_id):
    try:
        oid = ObjectId(event_id)
    except Exception:
        return jsonify({"error": "Event not found"}), 404
    record = detection_collection.find_one({"_id": oid})
    if not record:
        return jsonify({"error": "Event not found"}), 404
    item = _record_public(record, include_payload=True)
    # include raw stored fields explicitly for detail view
    item["detection_result"] = {
        "attack_type": item["attack_type"],
        "sub_attack_type": item["sub_attack_type"],
        "confidence": item["confidence"],
        "is_malicious": item["attack_type"] != "BENIGN",
    }
    return jsonify({"event": item})


@app.route("/api/health")
def api_health():
    now = _utcnow()
    mongo_status = {"ok": False, "name": "MongoDB"}
    mysql_status = {"ok": False, "name": "MySQL"}
    model_status = {"ok": False, "name": "ML classifier"}
    try:
        mongo_client.admin.command("ping")
        total_events = detection_collection.count_documents({})
        latest = detection_collection.find_one(sort=[("_id", -1)])
        mongo_status.update({
            "ok": True,
            "details": f"Connected ({MONGO_DB}.{detection_collection.name})",
            "total_events": total_events,
            "latest_event_at": (latest or {}).get("timestamp"),
        })
    except Exception as error:
        mongo_status["error"] = str(error)

    try:
        with db_engine.connect() as connection:
            connection.execute(text("SELECT 1"))
            users = connection.execute(text("SELECT COUNT(*) FROM users")).scalar() or 0
            posts = connection.execute(text("SELECT COUNT(*) FROM posts")).scalar() or 0
        mysql_status.update({"ok": True, "details": "Connected (blog_target)", "users": users, "posts": posts})
    except Exception as error:
        mysql_status["error"] = str(error)

    try:
        model_status.update({
            "ok": model is not None,
            "details": "Loaded" if model is not None else "Not loaded",
            "classes": len((model_statistics or {}).get("label_counts", {})),
            "holdout_accuracy": (model_statistics or {}).get("holdout_accuracy"),
        })
    except Exception as error:
        model_status["error"] = str(error)

    flask_status = {"ok": True, "name": "Flask application", "details": "Running", "server_time": now.isoformat()}
    detection_engine = {
        "ok": bool(model_status.get("ok")) and bool(mongo_status.get("ok")),
        "name": "Detection engine",
        "details": "Capturing and classifying requests" if model_status.get("ok") else "Model unavailable",
    }
    stream_status = {
        "ok": bool(mongo_status.get("ok")),
        "name": "Real-time event stream",
        "details": "SSE available (MongoDB polling)" if mongo_status.get("ok") else "Unavailable (MongoDB offline)",
    }
    components = [flask_status, mongo_status, mysql_status, model_status, detection_engine, stream_status]
    return jsonify({
        "status": "ok" if all(c.get("ok") for c in components) else "degraded",
        "checked_at": now.isoformat(),
        "components": components,
        "events_processed": mongo_status.get("total_events", 0),
    })


@app.route("/api/stream")
def api_stream():
    malicious_only = str(request.args.get("malicious_only") or "1").lower() in {"1", "true", "yes"}
    since_id = (request.args.get("since_id") or "").strip()
    last_id = None
    if since_id:
        try:
            last_id = ObjectId(since_id)
        except Exception:
            last_id = None

    def generate():
        nonlocal last_id
        # On first connect without since_id, start from latest so we don't replay old events.
        if last_id is None:
            latest = detection_collection.find_one(sort=[("_id", -1)], projection={"_id": 1})
            if latest:
                last_id = latest["_id"]
            yield f"event: ready\ndata: {json.dumps({'ok': True, 'server_time': _utcnow().isoformat()})}\n\n"
        last_heartbeat = time.time()
        while True:
            try:
                query = {}
                if last_id is not None:
                    query["_id"] = {"$gt": last_id}
                if malicious_only:
                    query["attack_type"] = {"$ne": "BENIGN"}
                new_records = list(detection_collection.find(query).sort("_id", 1).limit(50))
                for record in new_records:
                    last_id = record["_id"]
                    payload = _record_public(record, include_payload=True)
                    yield f"event: detection\ndata: {json.dumps(payload, default=str)}\n\n"
                now_t = time.time()
                if now_t - last_heartbeat >= 15:
                    yield f"event: heartbeat\ndata: {json.dumps({'t': _utcnow().isoformat()})}\n\n"
                    last_heartbeat = now_t
            except GeneratorExit:
                break
            except Exception as error:
                yield f"event: error\ndata: {json.dumps({'error': 'stream_error'})}\n\n"
            time.sleep(2)

    headers = {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
        "Connection": "keep-alive",
    }
    return Response(generate(), headers=headers)


@app.route("/api/detect", methods=["POST"])
def api_detect():
    data = request.get_json(silent=True) or request.form
    payload = str(data.get("payload", "")).strip()
    if not payload:
        return jsonify({"error": "payload is required"}), 400
    record = record_detection(
        payload,
        "api",
        str(data.get("field_name", "payload")),
        redact=bool(data.get("sensitive", False)),
    )
    return jsonify(record)


@app.route("/api/traffic", methods=["POST"])
def api_traffic():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "JSON object is required"}), 400

    source = str(data.get("source", "external"))
    fields = data.get("fields")
    if not isinstance(fields, dict):
        fields = {}
    if data.get("payload") is not None:
        fields["payload"] = data["payload"]

    detections = []
    for field_name, payload in fields.items():
        for key, value in flatten_json(payload, str(field_name)):
            record = record_detection(value, source, key)
            if record:
                detections.append(record)

    return jsonify({"detections": detections})


@app.errorhandler(413)
def payload_too_large(error):
    return jsonify({"error": "payload exceeds the 64 KB limit"}), 413


def _init_database_safely():
    try:
        init_database()
    except Exception as error:
        # Keep the SOC app running even if the blog-target DB is unavailable.
        # /api/health will report the actual MySQL status.
        logger.warning("Database initialization skipped: %s", error)


_init_database_safely()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
