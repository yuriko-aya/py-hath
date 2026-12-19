"""S3-compatible durable cache storage."""

from __future__ import annotations

import logging
import os
from typing import Iterator, Optional

from hath.config import get_config, resolve_s3_access_key, resolve_s3_secret_key

logger = logging.getLogger(__name__)

_client = None
_client_signature = None


def reset_client() -> None:
    """Drop the cached boto3 client. Used by tests and config changes."""
    global _client, _client_signature
    _client = None
    _client_signature = None


def normalize_prefix(prefix: str) -> str:
    value = (prefix or "").strip().lstrip("/")
    if value and not value.endswith("/"):
        value += "/"
    return value


def object_key(file_id: str) -> str:
    """Return the S3 object key matching the local cache layout."""
    cfg = get_config()
    prefix = normalize_prefix(cfg.s3_prefix)
    return f"{prefix}{file_id[:2]}/{file_id[2:4]}/{file_id}"


def range_prefix(static_range: str) -> str:
    cfg = get_config()
    prefix = normalize_prefix(cfg.s3_prefix)
    return f"{prefix}{static_range[:2]}/{static_range[2:4]}/"


def file_id_from_key(key: str) -> Optional[str]:
    if not key or key.endswith("/"):
        return None
    name = key.rsplit("/", 1)[-1]
    return name or None


def _signature() -> tuple:
    cfg = get_config()
    return (
        cfg.s3_endpoint_url,
        cfg.s3_bucket,
        cfg.s3_region,
        cfg.s3_force_path_style,
        resolve_s3_access_key(cfg),
        resolve_s3_secret_key(cfg),
    )


def get_client():
    """Return a boto3 S3 client for the configured endpoint."""
    global _client, _client_signature
    signature = _signature()
    if _client is not None and _client_signature == signature:
        return _client

    import boto3
    from botocore.config import Config as BotoConfig

    cfg = get_config()
    addressing = "path" if cfg.s3_force_path_style else "auto"
    _client = boto3.client(
        "s3",
        endpoint_url=cfg.s3_endpoint_url or None,
        region_name=cfg.s3_region or "us-east-1",
        aws_access_key_id=resolve_s3_access_key(cfg) or None,
        aws_secret_access_key=resolve_s3_secret_key(cfg) or None,
        config=BotoConfig(s3={"addressing_style": addressing}),
    )
    _client_signature = signature
    return _client


def _bucket() -> str:
    return get_config().s3_bucket


def ensure_bucket_reachable() -> bool:
    """Return True if the configured bucket can be reached."""
    cfg = get_config()
    if not cfg.s3_endpoint_url or not cfg.s3_bucket:
        logger.error("S3 endpoint or bucket is not configured")
        return False
    if not resolve_s3_access_key(cfg) or not resolve_s3_secret_key(cfg):
        logger.error("S3 credentials are not configured")
        return False
    try:
        get_client().head_bucket(Bucket=_bucket())
        logger.info("S3 bucket %s is reachable", cfg.s3_bucket)
        return True
    except Exception as e:
        logger.error("Failed to reach S3 bucket %s: %s", cfg.s3_bucket, e)
        return False


def exists(file_id: str) -> bool:
    try:
        get_client().head_object(Bucket=_bucket(), Key=object_key(file_id))
        return True
    except Exception as e:
        response = getattr(e, "response", None) or {}
        error_code = str((response.get("Error") or {}).get("Code", ""))
        status = (response.get("ResponseMetadata") or {}).get("HTTPStatusCode")
        if error_code in ("404", "NoSuchKey", "NotFound", "404 Not Found") or status == 404:
            return False
        logger.debug("S3 exists check failed for %s: %s", file_id, e)
        return False


def download_to_path(file_id: str, dest_path: str) -> bool:
    tmp_path = dest_path + ".s3tmp"
    try:
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        get_client().download_file(_bucket(), object_key(file_id), tmp_path)
        os.replace(tmp_path, dest_path)
        return True
    except Exception as e:
        logger.error("Failed to download %s from S3: %s", file_id, e)
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        return False


def upload_file(file_id: str, source_path: str) -> bool:
    try:
        get_client().upload_file(source_path, _bucket(), object_key(file_id))
        logger.debug("Uploaded %s to S3", file_id)
        return True
    except Exception as e:
        logger.error("Failed to upload %s to S3: %s", file_id, e)
        return False


def delete_object(file_id: str) -> bool:
    try:
        get_client().delete_object(Bucket=_bucket(), Key=object_key(file_id))
        return True
    except Exception as e:
        logger.error("Failed to delete S3 object %s: %s", file_id, e)
        return False


def list_objects(prefix: str = "") -> Iterator[dict]:
    """Yield {'key', 'size', 'file_id'} for objects under prefix."""
    cfg = get_config()
    full_prefix = prefix or normalize_prefix(cfg.s3_prefix)
    client = get_client()
    continuation = None
    while True:
        kwargs = {"Bucket": _bucket(), "Prefix": full_prefix}
        if continuation:
            kwargs["ContinuationToken"] = continuation
        response = client.list_objects_v2(**kwargs)
        for item in response.get("Contents") or []:
            key = item.get("Key") or ""
            file_id = file_id_from_key(key)
            if not file_id:
                continue
            yield {
                "key": key,
                "size": int(item.get("Size") or 0),
                "file_id": file_id,
            }
        if not response.get("IsTruncated"):
            break
        continuation = response.get("NextContinuationToken")


def delete_prefix(prefix: str) -> int:
    """Delete every object under prefix. Returns the number of deleted objects."""
    deleted = 0
    batch = []
    client = get_client()
    bucket = _bucket()

    def _flush(keys):
        nonlocal deleted
        if not keys:
            return
        client.delete_objects(
            Bucket=bucket,
            Delete={"Objects": [{"Key": key} for key in keys], "Quiet": True},
        )
        deleted += len(keys)

    try:
        for item in list_objects(prefix):
            batch.append(item["key"])
            if len(batch) >= 1000:
                _flush(batch)
                batch = []
        _flush(batch)
        return deleted
    except Exception as e:
        logger.error("Failed to delete S3 prefix %s: %s", prefix, e)
        return deleted
