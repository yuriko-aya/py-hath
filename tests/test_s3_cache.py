"""S3 durable cache and local hot-cache tests with a fake object store."""

import hashlib
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from hath import cache, db
from hath.config import Config, replace_config
from hath.http.app import app
from hath.paths import cache_file_path


class FakeObjectStore:
    def __init__(self):
        self.objects = {}

    def exists(self, file_id):
        return file_id in self.objects

    def download_to_path(self, file_id, dest_path):
        if file_id not in self.objects:
            return False
        Path(dest_path).parent.mkdir(parents=True, exist_ok=True)
        Path(dest_path).write_bytes(self.objects[file_id])
        return True

    def upload_file(self, file_id, source_path):
        self.objects[file_id] = Path(source_path).read_bytes()
        return True

    def delete_object(self, file_id):
        self.objects.pop(file_id, None)
        return True

    def list_objects(self, prefix=""):
        items = []
        for file_id, data in self.objects.items():
            key = f"{file_id[:2]}/{file_id[2:4]}/{file_id}"
            if prefix and not key.startswith(prefix) and prefix not in key:
                continue
            items.append({"key": key, "size": len(data), "file_id": file_id})
        return items

    def range_prefix(self, static_range):
        return f"{static_range[:2]}/{static_range[2:4]}/"

    def object_key(self, file_id):
        return f"{file_id[:2]}/{file_id[2:4]}/{file_id}"

    def ensure_bucket_reachable(self):
        return True


@pytest.fixture
def fake_store(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    cache_dir = tmp_path / "cache"
    data_dir.mkdir()
    cache_dir.mkdir()
    replace_config(Config(
        client_id="12345",
        client_key="secret",
        data_dir=str(data_dir),
        cache_dir=str(cache_dir),
        s3_endpoint_url="http://127.0.0.1:9000",
        s3_bucket="hath-cache",
        s3_access_key="access",
        s3_secret_key="secret",
        local_cache_limit_bytes=20,
        static_range=["aaaa"],
    ))
    db.close_thread_connection()
    db.initialize_database()
    store = FakeObjectStore()
    monkeypatch.setattr(cache, "object_store", store)
    yield store
    db.close_thread_connection()
    replace_config(Config())


def _file_id(content: bytes, suffix: str = "org") -> str:
    return f"{hashlib.sha1(content).hexdigest()}-{suffix}"


def _keystamp(file_id: str) -> str:
    import time
    stamp = str(int(time.time()))
    digest = hashlib.sha1(f"{stamp}-{file_id}-secret-hotlinkthis".encode()).hexdigest()[:10]
    return f"{stamp}-{digest}"


def test_s3_promote_counts_as_cache_hit(fake_store):
    content = b"from-s3-object"
    file_id = _file_id(content)
    fake_store.objects[file_id] = content
    db.update_file_count(file_id[:4])
    db.update_file_size(len(content))

    stamp = _keystamp(file_id)
    url = f"/h/{file_id}/keystamp={stamp};fileindex=1;xres=org/page.jpg"
    response = app.test_client().get(url)

    assert response.status_code == 200
    assert response.data == content
    assert Path(cache_file_path(file_id)).read_bytes() == content


def test_origin_miss_uploads_to_s3(fake_store, monkeypatch):
    content = b"from-origin"
    file_id = _file_id(content)
    remote = MagicMock()
    remote.headers = {"Content-Length": str(len(content))}
    remote.iter_content.return_value = [content]

    stamp = _keystamp(file_id)
    url = f"/h/{file_id}/keystamp={stamp};fileindex=9;xres=org/page.jpg"
    monkeypatch.setattr(cache, "fetch_remote_file", lambda *args, **kwargs: (True, remote))

    response = app.test_client().get(url)

    assert response.status_code == 200
    assert response.data == content
    assert fake_store.objects[file_id] == content
    assert db.get_cache_size() == len(content)


def test_local_eviction_keeps_s3_object(fake_store):
    first = b"1234567890"
    second = b"abcdefghijXX"
    first_id = _file_id(first, "aa")
    second_id = _file_id(second, "bb")

    path1 = cache_file_path(first_id)
    Path(path1).parent.mkdir(parents=True, exist_ok=True)
    Path(path1).write_bytes(first)
    assert cache._record_cached_file(path1, first_id, len(first))

    path2 = cache_file_path(second_id)
    Path(path2).parent.mkdir(parents=True, exist_ok=True)
    Path(path2).write_bytes(second)
    assert cache._record_cached_file(path2, second_id, len(second))

    assert first_id in fake_store.objects
    assert second_id in fake_store.objects
    assert db.get_local_cache_size() <= 20
    assert not Path(path1).exists()
    assert Path(path2).exists()


def test_blacklist_deletes_s3_and_local(fake_store, monkeypatch):
    content = b"blacklisted"
    file_id = _file_id(content)
    fake_store.objects[file_id] = content
    path = cache_file_path(file_id)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes(content)
    db.update_file_count(file_id[:4])
    db.update_file_size(len(content))
    db.upsert_local_file(file_id, len(content))

    result = MagicMock()
    result.ok = True
    result.body_lines = [file_id]
    monkeypatch.setattr(cache, "call_rpc", lambda *args, **kwargs: result)

    deleted = cache.blacklist_process(60)
    assert deleted == 1
    assert file_id not in fake_store.objects
    assert not Path(path).exists()


def test_force_rescan_lists_s3_objects(fake_store):
    content = b"durable-object"
    file_id = _file_id(content)
    # Place the object in static range aaaa by rewriting the hash prefix is hard;
    # use a file_id that starts with aaaa and matches SHA-1 of content if possible.
    # Inventory uses the object key name, not SHA-1, during S3 listing.
    file_id = "aaaa" + "b" * 36
    fake_store.objects[file_id] = content

    assert cache.cache_validation(force_rescan=True) is True
    assert db.get_cache_count() == 1
    assert db.get_cache_size() == len(content)
