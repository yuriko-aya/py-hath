import hashlib
import logging
import os
import shutil
import time
from datetime import datetime, timedelta
from pathlib import Path

from hath import db, object_store
from hath.config import get_config
from hath.constants import DEFAULT_LOCAL_CACHE_LIMIT_BYTES
from hath.http_client import get
from hath.paths import cache_file_path, cache_range_dir, get_cache_dir
from hath.rpc import call_rpc

logger = logging.getLogger(__name__)


def _local_limit_bytes() -> int:
    hath_config = get_config()
    try:
        limit = int(getattr(hath_config, "local_cache_limit_bytes", 0) or 0)
    except (TypeError, ValueError):
        limit = 0
    return limit if limit > 0 else DEFAULT_LOCAL_CACHE_LIMIT_BYTES


def _delete_local_file(file_id: str) -> None:
    file_path = cache_file_path(file_id)
    try:
        if os.path.isfile(file_path):
            os.remove(file_path)
    except OSError as e:
        logger.error(f"Error removing local cache file {file_path}: {e}")
    db.remove_local_file(file_id)


def evict_local_cache() -> None:
    """Drop least-recently-used local files until the hot cache is within the limit."""
    limit = _local_limit_bytes()
    while True:
        current = db.get_local_cache_size()
        if current <= limit:
            return
        oldest = db.get_oldest_local_file()
        newest_id = db.get_newest_local_file_id()
        if not oldest:
            return
        file_id, _size = oldest
        if newest_id and file_id == newest_id:
            logger.warning(
                "Local cache exceeds %s bytes with a single newest file %s; leaving it in place",
                limit,
                file_id,
            )
            return
        logger.info("Evicting local hot-cache file %s", file_id)
        _delete_local_file(file_id)


def rebuild_local_inventory() -> None:
    """Rebuild local_files from files currently on disk."""
    cache_dir = get_cache_dir()
    entries = []
    if os.path.isdir(cache_dir):
        for path in Path(cache_dir).glob("*/*/*"):
            if path.is_file() and not path.name.endswith(".s3tmp"):
                try:
                    entries.append((path.name, path.stat().st_size))
                except OSError:
                    continue
    db.replace_local_inventory(entries)
    evict_local_cache()


def delete_static_range(static_range: str):
    '''Delete static range from S3 and the local hot cache.'''
    deleted_objects = []
    try:
        deleted_objects = list(object_store.list_objects(object_store.range_prefix(static_range)))
    except Exception as e:
        logger.error(f"Failed to list S3 objects for static range {static_range}: {e}")

    for item in deleted_objects:
        file_id = item["file_id"]
        file_size = int(item.get("size") or 0)
        object_store.delete_object(file_id)
        db.update_file_count(static_range, removal=True)
        if file_size:
            db.update_file_size(file_size, removal=True)
        _delete_local_file(file_id)

    dir_path = cache_range_dir(static_range)
    if os.path.isdir(dir_path):
        shutil.rmtree(dir_path)
    db.remove_local_files_for_range(static_range)
    db.remove_static_range(static_range)


def cache_validation(force_rescan=False):
    """Validate the cache state before notifying the server."""
    logger.info("Starting cache validation...")
    hath_config = get_config()
    if not hath_config or not hath_config.client_id or not hath_config.client_key:
        logger.error("Configuration not available for cache validation")
        return False

    try:
        cache_dir = get_cache_dir()
        static_range = hath_config.static_range
        if not static_range or len(static_range) == 0:
            logger.debug("No static range defined, skipping cache validation")
            rebuild_local_inventory()
            return True  # Nothing to validate
        illegal_static_range = []
        if not force_rescan:
            logger.debug("Loading data from database...")
            local_static_range = db.get_static_range_list()
            if len(local_static_range) == 0:
                logger.warning("Database is empty... rescanning...")
            elif set(local_static_range).issubset(set(static_range)):
                logger.info("All static ranges in database are in the given list, skipping cache validation")
                rebuild_local_inventory()
                return True # All prefixes are valid
            else:
                illegal_static_range = list(set(local_static_range) - set(static_range))
        if illegal_static_range and not force_rescan:
            logger.warning(f"Found {len(illegal_static_range)} illegal static ranges {illegal_static_range}. Cleaning it up...")
            for prefix in illegal_static_range:
                logger.debug(f"Deleting illegal static range {prefix} and all files inside it...")
                delete_static_range(prefix)
            rebuild_local_inventory()
            return True
        if force_rescan:
            db.clean_up_data()
            logger.debug("Missing/empty database or force rescan requested, proceeding with full cache validation...")
            logger.debug("listing durable cache from S3...")
            objects = list(object_store.list_objects())
            s3_ids = set()
            deleted_count = 0
            for item in objects:
                file_id = item["file_id"]
                static_name = file_id[:4]
                if static_name not in static_range:
                    object_store.delete_object(file_id)
                    _delete_local_file(file_id)
                    deleted_count += 1
                    logger.debug(f"Deleted object outside static range: {file_id}")
                    continue
                s3_ids.add(file_id)
                db.update_file_count(static_name)
                db.update_file_size(int(item.get("size") or 0))

            uploaded_count = 0
            corrupt_count = 0
            local_files = [p for p in Path(cache_dir).glob("*/*/*") if p.is_file()]
            for file in local_files:
                file_id = file.name
                if file_id.endswith(".s3tmp"):
                    try:
                        file.unlink()
                    except OSError:
                        pass
                    continue
                static_name = file_id[:4]
                if static_name not in static_range:
                    try:
                        file.unlink()
                    except OSError:
                        pass
                    deleted_count += 1
                    continue
                if not verify_file_integrity(str(file), file_id):
                    try:
                        file.unlink()
                    except OSError:
                        pass
                    corrupt_count += 1
                    logger.debug(f"Deleted corrupt local file during rescan: {file}")
                    continue
                if file_id not in s3_ids:
                    if object_store.upload_file(file_id, str(file)):
                        db.update_file_count(static_name)
                        db.update_file_size(file.stat().st_size)
                        s3_ids.add(file_id)
                        uploaded_count += 1
                    else:
                        logger.warning(f"Failed to upload local orphan {file_id} to S3")

            logger.info("Cache validation completed successfully")
            if deleted_count > 0:
                logger.warning(f"Deleted {deleted_count} files outside of static range")
            if corrupt_count > 0:
                logger.warning(f"Deleted {corrupt_count} local files failing SHA-1 integrity check")
            if uploaded_count > 0:
                logger.info(f"Uploaded {uploaded_count} local files missing from S3")

        rebuild_local_inventory()
        return True

    except OSError as e:
        logger.error(f"Error accessing cache directory: {e}")
        return False
    except Exception as e:
        logger.error(f"Unexpected error during cache validation: {e}")
        return False

def blacklist_process(timespan: int):
    logger.debug(f"Processing blacklist for timespan: {timespan}")
    # Check hath_config before using it
    hath_config = get_config()
    if not hath_config or not getattr(hath_config, 'client_id', None) or not getattr(hath_config, 'client_key', None):
        logger.error("Missing hath_config, client_id or client_key for remote fetch")
        return False, None
    # Prepare actkey and acttime
    add = str(timespan)
    if not hath_config or not hath_config.client_id or not hath_config.client_key:
        logger.error("Missing client_id or client_key for remote fetch")
        return False, None
    result = call_rpc("get_blacklist", add, timeout=20)
    delete_count = 0
    if result.ok:
        logger.debug('Receive blacklist response (%s lines)', len(result.body_lines))
        for line in result.body_lines:
            if '-' in line:
                static_range = line[:4]
                file_id = line
                in_s3 = object_store.exists(file_id)
                file_path = cache_file_path(file_id)
                local_exists = os.path.exists(file_path)
                file_size = 0
                if in_s3:
                    try:
                        listed = [
                            item for item in object_store.list_objects(object_store.object_key(file_id))
                            if item["file_id"] == file_id
                        ]
                        if listed:
                            file_size = int(listed[0].get("size") or 0)
                    except Exception:
                        file_size = 0
                    object_store.delete_object(file_id)
                if local_exists:
                    try:
                        if not file_size:
                            file_size = Path(file_path).stat().st_size
                    except OSError:
                        pass
                    _delete_local_file(file_id)
                elif in_s3:
                    db.remove_local_file(file_id)
                if in_s3 or local_exists:
                    db.update_file_count(static_range, removal=True)
                    if file_size:
                        db.update_file_size(file_size, removal=True)
                    delete_count += 1

    return delete_count

def verify_file_integrity(file_path: str, file_id: str) -> bool:
    """Verify the integrity of the cached file by comparing its SHA-1 hash with the file_id."""
    if '-' in file_id:
        expected_hash = file_id.split('-', 1)[0]
    else:
        expected_hash = file_id

    try:
        sha1 = hashlib.sha1()
        with open(file_path, 'rb') as f:
            while chunk := f.read(8192):
                sha1.update(chunk)
        file_hash = sha1.hexdigest()
        if file_hash != expected_hash:
            logger.debug(
                f"File integrity check failed for {file_path}: expected {expected_hash}, got {file_hash}"
            )
            return False
        return True
    except Exception as e:
        logger.error(f"Error verifying file integrity: {e}")
        return False


def _record_cached_file(file_path: str, file_id: str, file_size: int = 0) -> bool:
    """Verify a newly written cache file, upload it to S3, and update metadata."""
    if not verify_file_integrity(file_path, file_id):
        logger.warning(f"Discarding corrupt cached file: {file_path}")
        try:
            os.remove(file_path)
        except OSError as e:
            logger.error(f"Error removing corrupt cached file {file_path}: {e}")
        db.remove_local_file(file_id)
        return False

    if not file_size:
        try:
            file_size = os.path.getsize(file_path)
        except OSError:
            file_size = 0

    db.upsert_local_file(file_id, file_size)

    if not object_store.upload_file(file_id, file_path):
        logger.error(f"Failed to store {file_id} in S3")
        evict_local_cache()
        return False

    static_name = file_id[:4]
    logger.debug(f"File cached at: {file_path}")
    db.update_last_access(static_name, new_file=True)
    if file_size:
        db.update_file_size(file_size)
    evict_local_cache()
    return True

def fetch_remote_file(fileindex: str, xres: str, file_id: str):
    try:
        # Check hath_config before using it
        hath_config = get_config()
        if not hath_config or not getattr(hath_config, 'client_id', None) or not getattr(hath_config, 'client_key', None):
            logger.error("Missing hath_config, client_id or client_key for remote fetch")
            return False, None
        # Prepare actkey and acttime
        add = f"{fileindex};{xres};{file_id}"
        if not hath_config or not hath_config.client_id or not hath_config.client_key:
            logger.error("Missing client_id or client_key for remote fetch")
            return False, None
        logger.debug("Fetching file location via RPC srfetch")
        result = call_rpc("srfetch", add, timeout=20)
        urls = []
        if result.ok:
            for line in result.body_lines:
                if line.startswith('http'):
                    urls.append(line.strip())
        if not urls:
            logger.error("No valid URL found in srfetch response")
            return False, None
        logger.debug(f"Found {len(urls)} URLs in srfetch response: {urls}")
        proxies = {}
        if hath_config.download_proxy:
            proxies.update({
                'http': hath_config.download_proxy,
                'https': hath_config.download_proxy
            })

        for url in urls:
            for attempt in range(1, 4):
                try:
                    logger.debug(f"Attempt {attempt} - Downloading file from: {url}")
                    file_resp = get(url, timeout=10, stream=True, proxies=proxies or None)
                    file_resp.raise_for_status()
                    logger.debug(f"Successfully downloaded from {url}")
                    return True, file_resp
                except Exception as e:
                    logger.error(f"Attempt {attempt} - Failed to download {url}: {e}")
            logger.error(f"Max retries reached for {url}")
        logger.error(f"All URLs {urls} failed to download")
        return False, None

    except Exception as e:
        logger.error(f"Remote fetch or download failed: {e}")
        return False, None

def get_throttled_speed():
    hath_config = get_config()
    chunk_size = 8192
    if not hath_config:
        logger.error("hath_config not available for throttled speed calculation")
        return 0

    config_throttled_bytes = hath_config.server.get('throttle_bytes')
    try:
        speed = int(config_throttled_bytes) if config_throttled_bytes is not None else 0
    except (ValueError, TypeError):
        logger.error(f"Invalid throttle_bytes configuration: {config_throttled_bytes}")
        speed = 0

    # Calculate sleep time based on throttled speed
    if speed > 0:
        sleep_time = chunk_size / speed
    else:
        sleep_time = 0

    return sleep_time

def generate_and_cache(file_path, file_id, file_resp, file_size):
    os.makedirs(os.path.dirname(file_path), exist_ok=True)
    sleep_time = get_throttled_speed()
    success = True
    try:
        with open(file_path, 'wb') as cache_file:
            for chunk in file_resp.iter_content(chunk_size=8192):
                if chunk:
                    cache_file.write(chunk)
                    yield chunk
                    time.sleep(sleep_time)
    except Exception as e:
        logger.error(f"Error generating and caching file {file_path}: {e}")
        yield b''  # Yield empty bytes on error to avoid breaking the response
        success = False
    finally:
        if success and not _record_cached_file(file_path, file_id, file_size):
            success = False

def serve_from_file(file_path, file_id):
    sleep_time = get_throttled_speed()
    static_name = file_id[:4]

    try:
        with open(file_path, 'rb') as img_file:
            while chunk := img_file.read(8192):
                yield chunk
                time.sleep(sleep_time)
    except Exception as e:
        logger.error(f"Error serving file {file_path}: {e}")
        yield b''  # Yield empty bytes on error to avoid breaking the response
    finally:
        db.update_last_access(static_name)
        db.touch_local_file(file_id)

def promote_from_object_store(file_path: str, file_id: str) -> bool:
    """Download a durable S3 object into the local hot cache."""
    if not object_store.exists(file_id):
        return False
    if not object_store.download_to_path(file_id, file_path):
        return False
    if not verify_file_integrity(file_path, file_id):
        logger.warning(f"Discarding corrupt S3 object: {file_id}")
        try:
            os.remove(file_path)
        except OSError:
            pass
        object_store.delete_object(file_id)
        db.remove_local_file(file_id)
        return False
    try:
        file_size = os.path.getsize(file_path)
    except OSError:
        file_size = 0
    db.upsert_local_file(file_id, file_size)
    db.update_last_access(file_id[:4])
    evict_local_cache()
    return os.path.isfile(file_path)

def prune_cache():
    '''Prune oldest cache due size limit'''
    oldest_static_file, time_stamp = db.get_oldest_static_range()
    one_week_ago = datetime.now() - timedelta(weeks=1)
    if oldest_static_file and time_stamp:
        static_range_time = datetime.fromtimestamp(time_stamp)
        if static_range_time > one_week_ago:
            logger.error('Oldest static file is less than one week old, not pruning.')
            return False
        else:
            logger.info(f"Pruned oldest static file from cache: {oldest_static_file} due to cache size constraint")
            delete_static_range(oldest_static_file)

def check_cache_size():
    """Check the durable S3 cache size and log it."""
    hath_config = get_config()
    if not hath_config:
        logger.error("hath_config not available for cache size check")
        return

    current_cache_size = db.get_cache_size()
    cache_size_limit  = hath_config.server.get('disklimit_bytes')

    try:
        max_cache_size = int(cache_size_limit) if cache_size_limit is not None else 0
    except (TypeError, ValueError):
        logger.warning(f'Invalid disklimit_bytes value in config: {cache_size_limit!r}')
        max_cache_size = 0  # fallback to no limit

    evict_local_cache()

    if current_cache_size == 0 or max_cache_size == 0:
        logger.warning('Get zero bytes cache size! Either cache empty or there is problem. Assuming OK')
        return True

    if max_cache_size > 0 and current_cache_size > max_cache_size:
        logger.warning(f'Cache size limit exceeded: current={current_cache_size} bytes, limit={max_cache_size} bytes')
        logger.warning('Start cleaning old static range')
        prune_cache()
        return True
    else:
        logger.debug(f'Cache size is within limits: current={current_cache_size} bytes, limit={max_cache_size} bytes')
        return True
