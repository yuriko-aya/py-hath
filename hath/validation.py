"""Startup configuration validation."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from hath.constants import MAX_PORT, MAX_WORKERS, MIN_PORT, VALID_LOG_LEVELS

_PROXY_SCHEMES = frozenset({"http", "https", "socks4", "socks5"})
_SHA1_HEX_LENGTH = 40


def is_sha1_hex(value: str) -> bool:
    """Return True if value is a 40-character hexadecimal SHA-1 digest."""
    if len(value) != _SHA1_HEX_LENGTH:
        return False
    try:
        int(value, 16)
        return True
    except ValueError:
        return False


def file_id_hash_part(file_id: str) -> str | None:
    """Extract the SHA-1 portion from a H@H file_id, or None if invalid."""
    hash_part = file_id.split('-', 1)[0] if '-' in file_id else file_id
    if is_sha1_hex(hash_part):
        return hash_part
    return None


def validate_proxy_url(proxy: str | None, name: str) -> list[str]:
    if proxy is None:
        return []
    parsed = urlparse(proxy)
    if parsed.scheme not in _PROXY_SCHEMES:
        return [f"{name} must use one of: {', '.join(sorted(_PROXY_SCHEMES))}"]
    if not parsed.hostname:
        return [f"{name} must include a host"]
    return []


def validate_startup_config(config: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    workers = config.get("workers", 4)
    if not isinstance(workers, int) or workers < 1 or workers > MAX_WORKERS:
        errors.append(f"workers must be an integer between 1 and {MAX_WORKERS}")

    if config.get("override_port"):
        port = config.get("hath_port")
        if port is None or not isinstance(port, int) or port < MIN_PORT or port > MAX_PORT:
            errors.append(f"hath_port must be an integer between {MIN_PORT} and {MAX_PORT}")

    log_level = config.get("log_level")
    if log_level is not None and str(log_level).upper() not in VALID_LOG_LEVELS:
        errors.append(f"log_level must be one of: {', '.join(sorted(VALID_LOG_LEVELS))}")

    for key in ("data_dir", "cache_dir", "log_dir", "config_dir"):
        value = config.get(key)
        if value is not None and (not isinstance(value, str) or not value.strip()):
            errors.append(f"{key} must be a non-empty string")

    errors.extend(validate_proxy_url(config.get("download_proxy"), "download_proxy"))
    errors.extend(validate_proxy_url(config.get("rpc_proxy"), "rpc_proxy"))
    errors.extend(validate_s3_config(config))

    local_limit = config.get("local_cache_limit_bytes")
    if local_limit is not None:
        if not isinstance(local_limit, int) or local_limit <= 0:
            errors.append("local_cache_limit_bytes must be a positive integer")

    return errors


def validate_s3_config(config: dict[str, Any]) -> list[str]:
    """S3-compatible durable cache settings are required."""
    errors: list[str] = []

    endpoint = (config.get("s3_endpoint_url") or "").strip()
    if not endpoint:
        errors.append("s3_endpoint_url is required")
    else:
        parsed = urlparse(endpoint)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            errors.append("s3_endpoint_url must be an http or https URL")

    bucket = (config.get("s3_bucket") or "").strip()
    if not bucket:
        errors.append("s3_bucket is required")

    access_key = (config.get("s3_access_key") or "").strip()
    secret_key = (config.get("s3_secret_key") or "").strip()
    if not access_key:
        errors.append("s3_access_key is required (settings or HATH_S3_ACCESS_KEY / AWS_ACCESS_KEY_ID)")
    if not secret_key:
        errors.append("s3_secret_key is required (settings or HATH_S3_SECRET_KEY / AWS_SECRET_ACCESS_KEY)")

    region = config.get("s3_region")
    if region is not None and (not isinstance(region, str) or not region.strip()):
        errors.append("s3_region must be a non-empty string")

    return errors
