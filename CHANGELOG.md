# Changelog

## Unreleased

### Added
- S3-compatible durable cache via `hath/object_store.py`
- Local hot cache capped at 10 GiB with per-file LRU eviction
- Required S3 settings, environment credential overrides, and startup bucket check

### Changed
- `/h/` serves local files, then promotes from S3, then fetches from the H@H origin
- Cache validation, blacklist, and static-range deletes operate on S3 inventory

### Fixed
- `/h/` cache hits resolve the local cache path absolutely so Flask `send_file()` does not look under the package directory
- A local cache file that disappears before serving is fetched from S3 or the H@H origin instead of returning HTTP 500

## 0.4.0

### Fixed
- First-run credential prompt now sets `Config.client_id` / `Config.client_key` immediately
- `disable_ip_check` default corrected in `run_gunicorn.py`
- Custom `data_dir`, `cache_dir`, and `download_dir` respected across modules

### Added
- `hath/` package with shared constants, paths, HTTP client, validation, and metrics
- `/health` readiness endpoint with certificate, disk, and DB checks
- Metrics and download status on `/status`
- Pytest suite and GitHub Actions CI (ruff + tests)
- `pyproject.toml`, `requirements-dev.txt`, deployment examples under `deploy/`
- Config hot-reload for log level on `refresh_settings`
- `trust_x_forwarded_for` and JSON logging options in `settings.py`
- SQLite `schema_version` table for future migrations

### Changed
- File serving uses `send_file()` for cache hits and streaming cache-on-miss
- Gunicorn launched via `gunicorn.conf.py` with sync workers by default (`worker_class = "sync"`)
- Removed unused `watchdog` and `waitress` dependencies
- Worker config cache path documented as `config/config.json`
