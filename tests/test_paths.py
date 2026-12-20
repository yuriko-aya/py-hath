"""Tests for hath.paths helpers."""

import os

from hath.config import Config, replace_config
from hath.paths import (
    cache_file_path,
    get_cache_dir,
    get_cert_path,
    get_config_dir,
    get_data_dir,
    get_key_path,
    get_p12_path,
    get_stats_sock_path,
)


def test_ssl_paths_under_data_dir():
    replace_config(Config(data_dir='custom-data'))
    assert get_data_dir() == 'custom-data'
    assert get_cert_path() == 'custom-data/client.crt'
    assert get_key_path() == 'custom-data/client.key'
    assert get_p12_path() == 'custom-data/client.p12'


def test_cache_paths_are_absolute(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    replace_config(Config(cache_dir='cache'))
    file_id = 'a' * 40
    assert get_cache_dir() == str(tmp_path / 'cache')
    assert cache_file_path(file_id) == str(tmp_path / 'cache' / 'aa' / 'aa' / file_id)
    assert os.path.isabs(cache_file_path(file_id))


def test_stats_sock_path(monkeypatch):
    monkeypatch.delenv('HATH_STATS_SOCK', raising=False)
    replace_config(Config(config_dir='config'))
    assert get_stats_sock_path() == 'config/hath-stats.sock'
    monkeypatch.setenv('HATH_STATS_SOCK', '/tmp/hath-stats.sock')
    assert get_stats_sock_path() == '/tmp/hath-stats.sock'
    assert get_config_dir() == 'config'
