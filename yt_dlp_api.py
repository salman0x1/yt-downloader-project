"""
YouTube Downloader Backend API
================================
Stack    : Flask + yt-dlp
Author   : ToolNest.xyz
Python   : 3.8+

Install  : pip install flask yt-dlp flask-cors flask-limiter
Run      : python yt_dlp_api.py
Prod     : gunicorn -w 4 -b 0.0.0.0:5000 yt_dlp_api:app
"""

import os
import re
import hashlib
import hmac
import time
import logging
from functools import wraps

from flask import Flask, request, jsonify, abort
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import yt_dlp

# ─────────────────────────────────────────────
# APP INIT
# ─────────────────────────────────────────────
app = Flask(__name__)

# ── CORS: only allow your WordPress domain ──
ALLOWED_ORIGINS = os.environ.get(
    "ALLOWED_ORIGINS",
    "https://toolnest.xyz,http://localhost"          # ← change to your domain
).split(",")

CORS(app, resources={r"/api/*": {"origins": ALLOWED_ORIGINS}})

# ── Rate Limiter (200/day, 30/hour, 5/minute per IP) ──
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "30 per hour", "5 per minute"],
    storage_uri="memory://",
)

# ── CSRF token secret (set via env var in production) ──
CSRF_SECRET = os.environ.get("CSRF_SECRET", "change-this-super-secret-key-in-production")

# ── Logging ──
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────

VALID_URL_PATTERNS = [
    r"^https?://(www\.)?youtube\.com/watch\?v=[\w\-]{11}",
    r"^https?://youtu\.be/[\w\-]{11}",
    r"^https?://(www\.)?youtube\.com/shorts/[\w\-]{11}",
    r"^https?://(www\.)?youtube\.com/embed/[\w\-]{11}",
    r"^https?://m\.youtube\.com/watch\?v=[\w\-]{11}",
]


def is_valid_youtube_url(url: str) -> bool:
    """Strict whitelist regex — only YouTube URLs pass."""
    url = url.strip()
    if len(url) > 2048:
        return False
    return any(re.match(p, url) for p in VALID_URL_PATTERNS)


def generate_csrf_token() -> str:
    """HMAC-SHA256 token with embedded timestamp."""
    ts = str(int(time.time()))
    sig = hmac.new(CSRF_SECRET.encode(), ts.encode(), hashlib.sha256).hexdigest()
    return f"{ts}.{sig}"


def verify_csrf_token(token: str, max_age: int = 3600) -> bool:
    """Validate CSRF token (max 1 hour old)."""
    try:
        ts_str, sig = token.split(".", 1)
        ts = int(ts_str)
        if time.time() - ts > max_age:
            return False
        expected = hmac.new(CSRF_SECRET.encode(), ts_str.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, sig)
    except Exception:
        return False


def require_csrf(f):
    """Decorator: enforce CSRF on state-changing endpoints."""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get("X-CSRF-Token") or request.json.get("csrf_token", "")
        if not verify_csrf_token(token):
            logger.warning("CSRF check failed from %s", request.remote_addr)
            abort(403, description="Invalid or expired CSRF token.")
        return f(*args, **kwargs)
    return decorated


def human_filesize(nbytes: int) -> str:
    for unit in ["B", "KB", "MB", "GB"]:
        if nbytes < 1024:
            return f"{nbytes:.1f} {unit}"
        nbytes /= 1024
    return f"{nbytes:.1f} TB"


# ─────────────────────────────────────────────
# ROUTES
# ─────────────────────────────────────────────

@app.route("/api/csrf-token", methods=["GET"])
def get_csrf_token():
    """Frontend fetches a fresh CSRF token on page load."""
    return jsonify({"csrf_token": generate_csrf_token()})


@app.route("/api/video-info", methods=["POST"])
@limiter.limit("5 per minute")
@require_csrf
def video_info():
    """
    POST /api/video-info
    Body : { "url": "https://youtube.com/watch?v=...", "csrf_token": "..." }
    Returns video metadata + available formats.
    """
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()

    # ── Input validation ──
    if not url:
        return jsonify({"success": False, "error": "URL is required."}), 400

    if not is_valid_youtube_url(url):
        return jsonify({"success": False, "error": "Invalid or unsupported URL. Only YouTube links are accepted."}), 400

    # ── yt-dlp fetch (metadata only, no download) ──
    ydl_opts = {
        "quiet": True,
        "no_warnings": True,
        "skip_download": True,
        "noplaylist": True,
        "socket_timeout": 15,
        "extractor_args": {"youtube": {"skip": ["dash", "hls"]}},
    }

    try:
        with yt_dlp.YoutubeDL(ydl_opts) as ydl:
            info = ydl.extract_info(url, download=False)
    except yt_dlp.utils.DownloadError as e:
        err_msg = str(e)
        if "Private video" in err_msg:
            user_msg = "This video is private and cannot be downloaded."
        elif "not available" in err_msg:
            user_msg = "This video is not available in your region or has been removed."
        elif "Sign in" in err_msg:
            user_msg = "This video requires sign-in and cannot be accessed."
        else:
            user_msg = "Could not fetch video info. The video may be restricted or unavailable."
        logger.warning("yt-dlp error for %s: %s", url, err_msg)
        return jsonify({"success": False, "error": user_msg}), 422

    except Exception as e:
        logger.error("Unexpected error: %s", e)
        return jsonify({"success": False, "error": "Server error. Please try again."}), 500

    # ── Build clean format list ──
    formats = []
    seen = set()

    for f in info.get("formats", []):
        ext = f.get("ext", "")
        height = f.get("height")
        acodec = f.get("acodec", "none")
        vcodec = f.get("vcodec", "none")
        url_f = f.get("url", "")
        filesize = f.get("filesize") or f.get("filesize_approx") or 0

        # Only keep mp4 video formats with audio
        if ext != "mp4":
            continue
        if vcodec == "none" or acodec == "none":
            continue
        if not height or not url_f:
            continue

        label = f"{height}p"
        if label in seen:
            continue
        seen.add(label)

        formats.append({
            "format_id": f.get("format_id"),
            "label": label,
            "ext": ext,
            "filesize": human_filesize(filesize) if filesize else "N/A",
            "url": url_f,
        })

    # ── Also add audio-only (mp3-equivalent) ──
    best_audio = None
    best_abr = 0
    for f in info.get("formats", []):
        if f.get("vcodec") == "none" and f.get("acodec") != "none":
            abr = f.get("abr") or 0
            if abr > best_abr:
                best_abr = abr
                best_audio = f

    if best_audio:
        fs = best_audio.get("filesize") or best_audio.get("filesize_approx") or 0
        formats.append({
            "format_id": best_audio.get("format_id"),
            "label": "Audio Only (MP3)",
            "ext": "webm",
            "filesize": human_filesize(fs) if fs else "N/A",
            "url": best_audio.get("url", ""),
        })

    # Sort: 1080p → 720p → 480p → 360p → Audio
    quality_order = {"1080p": 0, "720p": 1, "480p": 2, "360p": 3, "240p": 4, "144p": 5, "Audio Only (MP3)": 99}
    formats.sort(key=lambda x: quality_order.get(x["label"], 50))

    thumbnail = info.get("thumbnail", "")
    duration_s = info.get("duration", 0)
    duration = f"{duration_s // 60}:{duration_s % 60:02d}" if duration_s else "Unknown"

    return jsonify({
        "success": True,
        "title": info.get("title", "Unknown Title"),
        "channel": info.get("uploader", "Unknown"),
        "duration": duration,
        "thumbnail": thumbnail,
        "view_count": f"{info.get('view_count', 0):,}" if info.get("view_count") else "N/A",
        "formats": formats,
    })


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "yt-downloader-api"})


# ─────────────────────────────────────────────
# ERROR HANDLERS
# ─────────────────────────────────────────────

@app.errorhandler(403)
def forbidden(e):
    return jsonify({"success": False, "error": str(e.description)}), 403

@app.errorhandler(404)
def not_found(e):
    return jsonify({"success": False, "error": "Endpoint not found."}), 404

@app.errorhandler(429)
def rate_limited(e):
    return jsonify({"success": False, "error": "Too many requests. Please wait a moment and try again."}), 429

@app.errorhandler(500)
def server_error(e):
    return jsonify({"success": False, "error": "Internal server error."}), 500


# ─────────────────────────────────────────────
# RUN
# ─────────────────────────────────────────────
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    logger.info("Starting YT-Downloader API on port %s", port)
    app.run(host="0.0.0.0", port=port, debug=debug)
