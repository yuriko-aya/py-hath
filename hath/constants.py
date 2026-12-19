"""Shared constants for the H@H Python client."""

CLIENT_VERSION = "0.4.1"
CLIENT_BUILD = "181"

USER_AGENT = f"Hentai@Home Python Client {CLIENT_VERSION}"

VALID_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})
MIN_PORT = 1
MAX_PORT = 65535
MAX_WORKERS = 64

# Local hot-cache cap when durable objects live in S3-compatible storage.
DEFAULT_LOCAL_CACHE_LIMIT_BYTES = 10 * 1024 * 1024 * 1024
