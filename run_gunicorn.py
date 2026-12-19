#!/usr/bin/env python3
'''
Run the Hentai@Home Flask client using Gunicorn WSGI server
'''
import argparse
import logging
import os
import shutil
import subprocess
import sys
from typing import Optional

import settings
from hath import db
from hath.config import get_config, initialize
from hath.logging import set_file_log_level, setup_file_logging
from hath.metrics import flush_metrics, start_metrics_flusher
from hath.paths import get_cache_dir, get_cert_path, get_key_path
from hath.rpc_protocol import FatalStartupError
from hath.stats_client import wait_for_socket
from hath.validation import validate_startup_config


def _env_flag(name: str) -> bool:
    return os.environ.get(name, '').strip().lower() in ('1', 'true', 'yes')


def _build_config(args) -> dict:
    config = {
        'workers': getattr(settings, 'workers', 4),
        'worker_class': getattr(settings, 'worker_class', 'sync'),
        'worker_connections': getattr(settings, 'worker_connections', 1000),
        'zip_downloaded': getattr(settings, 'zip_downloaded', True),
        'data_dir': getattr(settings, 'data_dir', 'data'),
        'cache_dir': getattr(settings, 'cache_dir', 'cache'),
        'download_dir': getattr(settings, 'download_dir', 'download'),
        'log_dir': getattr(settings, 'log_dir', 'log'),
        'config_dir': getattr(settings, 'config_dir', 'config'),
        'override_port': getattr(settings, 'override_port', False),
        'hath_port': getattr(settings, 'hath_port', 443),
        'log_level': getattr(settings, 'log_level', None),
        'override_log': False,
        'disable_ip_check': getattr(settings, 'disable_ip_check', False),
        'trust_x_forwarded_for': getattr(settings, 'trust_x_forwarded_for', False),
        'download_proxy': getattr(settings, 'download_proxy', None),
        'rpc_proxy': getattr(settings, 'rpc_proxy', None),
        'json_logs': getattr(settings, 'json_logs', False),
        's3_endpoint_url': getattr(settings, 's3_endpoint_url', ''),
        's3_bucket': getattr(settings, 's3_bucket', ''),
        's3_region': getattr(settings, 's3_region', 'us-east-1'),
        's3_prefix': getattr(settings, 's3_prefix', ''),
        's3_access_key': getattr(settings, 's3_access_key', ''),
        's3_secret_key': getattr(settings, 's3_secret_key', ''),
        's3_force_path_style': getattr(settings, 's3_force_path_style', True),
        'local_cache_limit_bytes': getattr(
            settings, 'local_cache_limit_bytes', 10 * 1024 * 1024 * 1024
        ),
    }

    if _env_flag('HATH_DEBUG'):
        config['log_level'] = 'DEBUG'
        config['override_log'] = True

    if args.workers is not None:
        config['workers'] = args.workers
    if args.log_dir is not None:
        config['log_dir'] = args.log_dir
    if args.data_dir is not None:
        config['data_dir'] = args.data_dir
    if args.cache_dir is not None:
        config['cache_dir'] = args.cache_dir
    if args.config_dir is not None:
        config['config_dir'] = args.config_dir
    if args.override_port:
        config['override_port'] = True
    if args.port is not None:
        config['hath_port'] = args.port
    if args.no_zip:
        config['zip_downloaded'] = False
    if args.disable_ip_check:
        config['disable_ip_check'] = True
    if args.trust_x_forwarded_for:
        config['trust_x_forwarded_for'] = True
    if args.download_proxy is not None:
        config['download_proxy'] = args.download_proxy
    if args.rpc_proxy is not None:
        config['rpc_proxy'] = args.rpc_proxy
    if args.log_level is not None:
        config['log_level'] = args.log_level

    if config['log_level'] is not None:
        config['override_log'] = True
    elif config['log_level'] is None:
        config['log_level'] = 'DEBUG'

    env_endpoint = os.environ.get('HATH_S3_ENDPOINT_URL')
    env_bucket = os.environ.get('HATH_S3_BUCKET')
    if env_endpoint:
        config['s3_endpoint_url'] = env_endpoint
    if env_bucket:
        config['s3_bucket'] = env_bucket

    # Resolve credentials after settings so validation sees env overrides.
    config['s3_access_key'] = (
        os.environ.get('HATH_S3_ACCESS_KEY')
        or os.environ.get('AWS_ACCESS_KEY_ID')
        or config.get('s3_access_key')
        or ''
    )
    config['s3_secret_key'] = (
        os.environ.get('HATH_S3_SECRET_KEY')
        or os.environ.get('AWS_SECRET_ACCESS_KEY')
        or config.get('s3_secret_key')
        or ''
    )

    return config


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description='Run Hentai@Home client with Gunicorn')
    parser.add_argument('--workers', type=int, help='Number of Gunicorn worker processes')
    parser.add_argument('--log-level', help='Logging level (DEBUG, INFO, WARNING, ERROR)')
    parser.add_argument('--log-dir', help='Log file path')
    parser.add_argument('--data-dir', help='Data directory for SSL certs and DB')
    parser.add_argument('--cache-dir', help='Cache directory')
    parser.add_argument('--override-port', action='store_true', help='Use hath override port')
    parser.add_argument('--host', help='Listen address, overriding the host from the H@H client page')
    parser.add_argument('--port', type=int, help='Hath port (default 443 for HTTPS)')
    parser.add_argument('--no-zip', action='store_true', help='Disable ZIP compression for downloaded galleries')
    parser.add_argument('--config-dir', help='Configuration directory')
    parser.add_argument('--disable-ip-check', action='store_true', help='Disable source IP check')
    parser.add_argument('--trust-x-forwarded-for', action='store_true', help='Trust X-Forwarded-For for servercmd IP checks')
    parser.add_argument('--download-proxy', help='Proxy for gallery download')
    parser.add_argument('--rpc-proxy', help='Proxy for RPC requests')
    parser.add_argument(
        '--force-rescan',
        action='store_true',
        help='Rebuild cache inventory from disk (full cache validation)',
    )
    parser.add_argument(
        '--stop-after-init',
        action='store_true',
        help='Run initialization and validation, then exit without starting the server',
    )
    return parser


def _log_startup_disk(hath_config, logger) -> None:
    """Log assigned cache size vs free space (H@H 1.6.6 startup messaging)."""
    try:
        cache_dir = get_cache_dir()
        usage = shutil.disk_usage(cache_dir)
        limit = int(hath_config.server.get('disklimit_bytes') or 0)
        cache_size = db.get_cache_size() or 0
        gib = 1073741824
        if limit:
            available = usage.free + cache_size
            logger.info(
                'Cache limit %.0f GiB; disk space available for cache %.0f GiB',
                limit / gib,
                available / gib,
            )
        if usage.total and usage.free < usage.total * 0.1:
            logger.warning(
                'The storage device used for the cache has less than 10%% free space. '
                'This is fine for SSDs, but HDDs typically need 10-15%% free to avoid fragmentation.'
            )
    except Exception as e:
        logger.debug('Startup disk status unavailable: %s', e)


def _validate_runtime_config(hath_config, config, logger) -> bool:
    """Verify host, port, and SSL files before starting or after init-only runs."""
    flask_config = hath_config.server
    host = flask_config.get('host')
    port = config['hath_port'] if config['override_port'] else flask_config.get('port')

    if not host or not port:
        logger.error('Invalid host or port configuration')
        return False

    cert_file_path = get_cert_path()
    key_file_path = get_key_path()

    if not os.path.exists(cert_file_path) or not os.path.exists(key_file_path):
        logger.error('SSL certificate or key file not found')
        return False

    return True


def _start_stats_process(config_dir: str, logger) -> Optional[subprocess.Popen]:
    sock_path = os.path.join(config_dir, 'hath-stats.sock')
    os.environ['HATH_STATS_SOCK'] = sock_path
    app_dir = os.path.dirname(os.path.abspath(__file__))
    env = os.environ.copy()
    env['HATH_STATS_SOCK'] = sock_path
    env['PYTHONPATH'] = app_dir + os.pathsep + env.get('PYTHONPATH', '')
    try:
        proc = subprocess.Popen(
            [sys.executable, '-m', 'hath.stats_server'],
            cwd=app_dir,
            env=env,
        )
    except Exception as e:
        logger.warning('Failed to start stats aggregator: %s', e)
        return None
    if wait_for_socket(sock_path):
        logger.info('Stats aggregator ready on %s', sock_path)
    else:
        logger.warning('Stats aggregator did not become ready on %s', sock_path)
    return proc


def _stop_stats_process(proc: Optional[subprocess.Popen], logger) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        logger.warning('Stats aggregator did not exit; killing')
        proc.kill()


def main():
    parser = _build_arg_parser()
    args = parser.parse_args()

    if args.override_port and args.port is None:
        parser.error('--override-port requires --port to be set')

    config = _build_config(args)

    errors = validate_startup_config(config)
    if errors:
        for err in errors:
            print(f'Configuration error: {err}', file=sys.stderr)
        sys.exit(1)

    os.makedirs(config['log_dir'], exist_ok=True)
    os.makedirs(config['cache_dir'], exist_ok=True)
    os.makedirs(config['data_dir'], exist_ok=True)
    os.makedirs(config['download_dir'], exist_ok=True)
    os.makedirs(config['config_dir'], exist_ok=True)

    setup_file_logging(config['log_dir'], json_logs=config['json_logs'])
    logger = logging.getLogger(__name__)
    logger.info('Initializing Hentai@Home client for Gunicorn deployment...')

    hath_config = get_config()

    try:
        if not initialize(config):
            logger.error('Failed to initialize configuration')
            sys.exit(1)
    except FatalStartupError as e:
        logger.error('%s (%s)', e, e.code)
        sys.exit(1)

    if args.host:
        hath_config.server['host'] = args.host
        logger.info('Listen host overridden to %s', args.host)
        from hath.config import save_config_cache
        save_config_cache()

    if config['override_log']:
        log_level = config['log_level'].upper()
        numeric_level = getattr(logging, log_level, None)
        if not isinstance(numeric_level, int):
            logger.error(f'Invalid log level: {config["log_level"]}')
            sys.exit(1)
        logger.info(f'Log level overridden to {log_level}')
        logging.getLogger().setLevel(numeric_level)
        set_file_log_level(numeric_level)
    elif hath_config.server.get('disable_logging', False):
        logger.info('Setting log level to WARNING as per configuration')
        logging.getLogger().setLevel(logging.WARNING)
        set_file_log_level(logging.WARNING)

    from hath import cache as cache_manager

    missing_db = db.initialize_database()
    verify_cache = get_config().verify_cache_requested
    force_rescan = args.force_rescan or missing_db or verify_cache
    if force_rescan and args.force_rescan:
        logger.info('Force rescan requested via --force-rescan')
    elif force_rescan and verify_cache:
        logger.info('Force rescan enabled because server requested verify_cache')
    elif force_rescan:
        logger.info('Force rescan enabled because database is new or empty')

    from hath.object_store import ensure_bucket_reachable

    if not ensure_bucket_reachable():
        logger.error('S3-compatible cache bucket is not reachable')
        sys.exit(1)

    if not cache_manager.cache_validation(force_rescan=force_rescan):
        logger.error('Cache validation failed')
        sys.exit(1)

    _log_startup_disk(hath_config, logger)

    if not _validate_runtime_config(hath_config, config, logger):
        sys.exit(1)

    if args.stop_after_init:
        logger.info('Initialization complete (--stop-after-init); exiting without starting server')
        sys.exit(0)

    from hath import lifecycle

    stats_proc = _start_stats_process(config['config_dir'], logger)
    start_metrics_flusher(include_gauges=True)

    lifecycle.setup_shutdown_handlers()
    lifecycle.start_background_task()

    logger.info('Configuration initialized successfully')

    flask_config = hath_config.server
    host = flask_config['host']
    port = config['hath_port'] if config['override_port'] else flask_config['port']

    logger.info(f'Starting Gunicorn server on {host}:{port}')

    cert_file_path = get_cert_path()
    key_file_path = get_key_path()

    venv_python = sys.executable
    venv_dir = os.path.dirname(os.path.dirname(venv_python))
    gunicorn_executable = os.path.join(venv_dir, 'bin', 'gunicorn')
    if not os.path.exists(gunicorn_executable):
        logger.warning('Virtual environment gunicorn not found; falling back to system gunicorn')
        gunicorn_executable = 'gunicorn'

    conf_path = os.path.join(os.path.dirname(__file__), 'gunicorn.conf.py')
    pid_path = os.path.join(config['config_dir'], 'gunicorn.pid')

    os.environ['HATH_WORKERS'] = str(config['workers'])
    os.environ['HATH_WORKER_CLASS'] = config['worker_class']
    os.environ['HATH_WORKER_CONNECTIONS'] = str(config['worker_connections'])
    os.environ['HATH_BIND'] = f'{host}:{port}'
    os.environ['HATH_CERTFILE'] = cert_file_path
    os.environ['HATH_KEYFILE'] = key_file_path
    os.environ['HATH_PIDFILE'] = pid_path
    os.environ['HATH_ACCESSLOG'] = os.path.join(config['log_dir'], 'gunicorn_access.log')
    os.environ['HATH_ERRORLOG'] = os.path.join(config['log_dir'], 'gunicorn_error.log')

    gunicorn_cmd = [
        gunicorn_executable,
        '-c', conf_path,
        'wsgi:application',
    ]

    logger.info(
        'Gunicorn: %s workers, worker_class=%s, worker_connections=%s',
        config['workers'],
        config['worker_class'],
        config['worker_connections'],
    )

    try:
        logger.info('Starting HTTPS server with Gunicorn (SSL required for Hentai@Home)...')
        subprocess.run(gunicorn_cmd, check=True)
    except KeyboardInterrupt:
        logger.info('Shutdown signal received, stopping server...')
    except subprocess.CalledProcessError as e:
        logger.error(f'Gunicorn process failed with exit code {e.returncode}')
        sys.exit(1)
    except FileNotFoundError:
        logger.error('Gunicorn not found - please install with: pip install gunicorn')
        sys.exit(1)
    finally:
        flush_metrics(include_gauges=True)
        _stop_stats_process(stats_proc, logger)


if __name__ == '__main__':
    main()
