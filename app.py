import logging
from datetime import datetime, timezone

from flask import Flask, render_template, request
from pymongo import MongoClient

from train_detector import (
    MONGO_DB,
    MONGO_URI,
    load_classifier,
    predict_payload,
)


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

model, model_statistics = load_classifier()
mongo_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
detection_collection = mongo_client[MONGO_DB]["webattack_detections"]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [DETECTION] %(message)s",
)
logger = logging.getLogger("webattack.target")

POSTS = {
    "building-better-apis": {
        "title": "Building Better APIs",
        "category": "Development",
        "summary": "A practical guide to clear endpoints, useful errors, and predictable data.",
        "body": (
            "Good APIs begin with consistent resource names and a clear contract. "
            "Keep responses predictable, document edge cases, and return useful errors."
        ),
        "author": "Maya Chen",
        "date": "December 16, 2026",
    },
    "morning-routines": {
        "title": "Small Morning Routines That Make a Difference",
        "category": "Lifestyle",
        "summary": "Simple habits that help start a focused and productive day.",
        "body": (
            "A calm morning does not require an elaborate plan. "
            "A glass of water, a short walk, and a few priorities can be enough."
        ),
        "author": "Jordan Lee",
        "date": "December 14, 2026",
    },
    "remote-work-tools": {
        "title": "Tools That Improve Remote Collaboration",
        "category": "Technology",
        "summary": "The communication and planning tools teams use to stay aligned.",
        "body": (
            "Effective remote work depends on explicit ownership and asynchronous updates. "
            "Choose tools that reduce friction instead of creating more work."
        ),
        "author": "Sam Rivera",
        "date": "December 10, 2026",
    },
}

COMMENTS = {slug: [] for slug in POSTS}


def record_detection(payload, source, field_name):
    if not payload:
        return None

    result = predict_payload(model, payload)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "field_name": field_name,
        "payload": payload,
        **result,
    }

    logger.info(
        "source=%s field=%s prediction=%s/%s confidence=%.2f payload=%r",
        source,
        field_name,
        result["attack_type"],
        result["sub_attack_type"],
        result["confidence"],
        payload,
    )

    try:
        detection_collection.insert_one(dict(record))
    except Exception as error:
        app.logger.warning("Could not save detection to MongoDB: %s", error)

    return record


@app.route("/", methods=["GET", "POST"])
def index():
    query = request.args.get("q", "").strip()
    if query:
        record_detection(query, "search", "q")
        matches = [
            {"slug": slug, **post}
            for slug, post in POSTS.items()
            if query.lower()
            in (post["title"] + post["summary"] + post["body"]).lower()
        ]
    else:
        matches = [{"slug": slug, **post} for slug, post in POSTS.items()]
    return render_template(
        "index.html",
        posts=matches,
        query=query,
    )


@app.route("/post/<slug>", methods=["GET", "POST"])
def post(slug):
    post = POSTS.get(slug)
    if post is None:
        return render_template("404.html"), 404

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        comment = request.form.get("comment", "").strip()
        record_detection(name, "comment_name", "name")
        record_detection(comment, "comment", "comment")
        if name and comment:
            COMMENTS[slug].insert(0, {"name": name, "body": comment})

    return render_template(
        "post.html",
        slug=slug,
        post=post,
        comments=COMMENTS[slug],
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        record_detection(username, "login", "username")
        record_detection(password, "login", "password")
        message = "Demo login submitted. No account or session was created."
    return render_template("login.html", message=message)


@app.route("/about")
def about():
    return render_template("about.html")


@app.errorhandler(413)
def payload_too_large(error):
    return jsonify({"error": "payload exceeds the 64 KB limit"}), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
