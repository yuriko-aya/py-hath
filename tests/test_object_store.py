"""Object-store helpers with a mocked boto3 client."""

from unittest.mock import MagicMock

from hath import object_store
from hath.config import Config, replace_config


def _config():
    replace_config(Config(
        s3_endpoint_url="http://127.0.0.1:9000",
        s3_bucket="hath-cache",
        s3_region="us-east-1",
        s3_prefix="node1",
        s3_access_key="access",
        s3_secret_key="secret",
        s3_force_path_style=True,
    ))
    object_store.reset_client()


def test_object_key_uses_hash_layout_and_prefix():
    _config()
    file_id = "abcd" + "e" * 36
    assert object_store.object_key(file_id) == f"node1/ab/cd/{file_id}"
    assert object_store.range_prefix("abcd") == "node1/ab/cd/"


def test_ensure_bucket_reachable_heads_bucket(monkeypatch):
    _config()
    client = MagicMock()
    monkeypatch.setattr(object_store, "get_client", lambda: client)
    assert object_store.ensure_bucket_reachable() is True
    client.head_bucket.assert_called_once_with(Bucket="hath-cache")


def test_upload_and_exists_use_client(monkeypatch, tmp_path):
    _config()
    client = MagicMock()
    monkeypatch.setattr(object_store, "get_client", lambda: client)
    source = tmp_path / "blob"
    source.write_bytes(b"abc")
    file_id = "abcd" + "e" * 36

    assert object_store.upload_file(file_id, str(source)) is True
    client.upload_file.assert_called_once()

    client.head_object.return_value = {}
    assert object_store.exists(file_id) is True
    client.head_object.assert_called_with(
        Bucket="hath-cache",
        Key=f"node1/ab/cd/{file_id}",
    )
