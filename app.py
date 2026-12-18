import logging
from collections import Counter
from datetime import datetime, timedelta, timezone

from flask import Flask, jsonify, redirect, render_template, request, session, url_for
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


def record_detection(payload, source, field_name, redact=False):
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
        detection_collection.insert_one(dict(record))
    except Exception as error:
        app.logger.warning("Could not save detection to MongoDB: %s", error)

    return record


@app.before_request
def capture_http_values():
    if request.endpoint in {
        "api_detect",
        "api_traffic",
        "dashboard",
        "api_dashboard",
    }:
        return

    for key, value in request.args.items():
        record_detection(value, f"http:{request.method}", key)

    for key, value in request.form.items():
        redact = key.lower() in SENSITIVE_FIELDS
        record_detection(value, f"http:{request.method}", key, redact=redact)

    if request.is_json:
        for key, value in flatten_json(request.get_json(silent=True) or {}):
            redact = key.rsplit(".", 1)[-1].lower() in SENSITIVE_FIELDS
            record_detection(value, f"http:{request.method}", key, redact=redact)


@app.route("/", methods=["GET"])
def index():
    query = request.args.get("q", "").strip()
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

    return render_template("target/index.html", posts=posts, query=query)


@app.route("/post/<slug>", methods=["GET", "POST"])
def post_detail(slug):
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


@app.route("/api/dashboard")
def api_dashboard():
    limit = max(1, min(request.args.get("limit", 300, type=int), 1000))
    records = list(
        detection_collection.find(
            {},
            {
                "_id": 0,
                "timestamp": 1,
                "source": 1,
                "field_name": 1,
                "payload": 1,
                "attack_type": 1,
                "sub_attack_type": 1,
                "confidence": 1,
            },
        )
        .sort("timestamp", -1)
        .limit(limit)
    )

    attack_counts = Counter(
        record.get("attack_type", "UNKNOWN") for record in records
    )
    subtype_counts = Counter(
        record.get("sub_attack_type", "UNKNOWN") for record in records
    )
    source_counts = Counter(record.get("source", "unknown") for record in records)

    malicious = sum(
        count
        for attack, count in attack_counts.items()
        if attack != "BENIGN"
    )
    confidences = [
        float(record["confidence"])
        for record in records
        if isinstance(record.get("confidence"), (int, float))
    ]

    hourly = []
    now = datetime.now(timezone.utc)
    for hours_ago in range(23, -1, -1):
        start = (now - timedelta(hours=hours_ago)).replace(
            minute=0, second=0, microsecond=0
        )
        end = start + timedelta(hours=1)
        total = 0
        for record in records:
            try:
                timestamp = datetime.fromisoformat(record["timestamp"])
                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(tzinfo=timezone.utc)
            except (KeyError, TypeError, ValueError):
                continue
            if start <= timestamp < end:
                total += 1
        hourly.append(
            {
                "hour": start.strftime("%H:00"),
                "count": total,
            }
        )

    return jsonify(
        {
            "records": records,
            "summary": {
                "total": len(records),
                "malicious": malicious,
                "benign": attack_counts.get("BENIGN", 0),
                "average_confidence": (
                    sum(confidences) / len(confidences) if confidences else 0
                ),
                "unique_subtypes": len(subtype_counts),
            },
            "attack_counts": dict(sorted(attack_counts.items())),
            "subtype_counts": dict(sorted(subtype_counts.items())),
            "source_counts": dict(sorted(source_counts.items())),
            "hourly": hourly,
            "model": model_statistics,
            "server_time": now.isoformat(),
        }
    )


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


init_database()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
