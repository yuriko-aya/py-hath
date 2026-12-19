## ⚠️ DISCLAIMER

**WARNING: Use at your own risk. The author(s) of this software will not take any responsibility for any data loss, corruption, or other damages that may occur from using this program. Always backup your data before use.**

# Hentai@Home Python Client

A robust, modular Python implementation of a Hentai@Home client that provides high-performance image caching and serving capabilities with enterprise-grade architecture.

## Features

### Core Functionality
- **Modular Architecture**: Clean separation of concerns with dedicated managers for different functionalities
- **Flask-based Web Server**: High-performance image serving with multi-threaded request handling
- **SSL/TLS Security**: Full PKCS#12 certificate support with automatic certificate management
- **SQLite Database**: Persistent cache management with WAL mode for high concurrency
- **Advanced Caching**: S3-compatible durable cache with a 10 GiB local hot cache, validation, and cleanup
- **Server Communication**: Real-time synchronization with H@H network servers via RPC
- **Background Task Management**: Automated background processes with proper coordination

### Advanced Features
- **Database-Driven Cache**: SQLite-based cache management with transaction safety
- **Download Manager**: Automated gallery downloading with ZIP compression and retry logic
- **Event System**: Centralized event management for coordinated operations
- **Configuration Singleton**: Thread-safe configuration management across workers
- **Verification System**: Automated cache integrity verification
- **Storage Management**: Durable objects in S3-compatible storage; local disk limited to 10 GiB
- **Comprehensive Logging**: Structured logging with rotation and multiple log levels
- **Production Ready**: Gunicorn integration with proper worker coordination
- **Proxy Support**: SOCKS and HTTP proxy support for downloads and RPC communication
- **System Monitoring**: Process and system resource monitoring with psutil

## Prerequisites

- **Python**: 3.8 or higher
- **System**: Linux/Unix recommended (tested on Linux)
- **Database**: SQLite 3.7+ (for WAL mode support)
- **Prerequisites**: Valid Hentai@Home client ID and key (will be prompted on first run)
- **Certificates**: SSL certificates are automatically downloaded from the H@H servers
- **Network**: Stable internet connection with appropriate firewall configuration
- **S3-compatible storage**: Endpoint, bucket, and credentials for the durable cache

## Installation

### Quick Start

1. **Clone or Download**: Get the project files to your desired directory

2. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the Application**:
   ```bash
   # Development mode
   python run_gunicorn.py
   
   # Or using the WSGI application directly
   python wsgi.py
   ```

4. **Enter Credentials**: On first run, you'll be prompted to enter your H@H client ID and key

5. **Automatic Setup**: The application will automatically:
   - Download and configure SSL certificates
   - Initialize the SQLite database
   - Set up cache directories
   - Configure logging

That's it! No manual file creation or certificate management required.

### Dependencies
The application requires the following Python packages:

```
Flask>=2.3.0          # Web framework
requests[socks]>=2.31.0 # HTTP client with SOCKS proxy support
cryptography>=41.0.0  # SSL/TLS and certificate handling
gunicorn>=21.2.0      # Production WSGI server (recommended)
gevent>=25.8.2        # Optional async workers (set worker_class = "gevent" in settings.py)
psutil>=7.0.0         # System and process utilities
boto3>=1.34.0         # S3-compatible durable cache
```

All dependencies are automatically installed via `pip install -r requirements.txt`.

### Production Deployment
```bash
# Recommended: Using Gunicorn (production-ready)
python run_gunicorn.py

# Alternative: Direct WSGI execution
python wsgi.py
```

## Architecture

### Modular Design
The application lives in the `hath` package. Process entry points stay at the repository root.

- **`hath/http/`**: Flask application, `/h/` file serving, `/servercmd`, and status proxies
- **`hath/lifecycle.py`**: Client start, still-alive, shutdown, and Gunicorn reload
- **`hath/cache.py`**: Cache fetch, streaming, S3 promote, and cleanup
- **`hath/object_store.py`**: S3-compatible durable cache client
- **`hath/config.py`**: Config dataclass singleton and `config.json` load/save
- **`hath/db.py`**: SQLite database operations with connection pooling
- **`hath/download.py`**: Gallery download management with automatic ZIP compression
- **`hath/certs.py`**: PKCS#12 download and PEM conversion
- **`hath/logging.py`**: Logging configuration and management
- **`hath/rpc.py`**: Server communication and RPC handling
- **`hath/storage.py`**: Disk-space checks
- **`hath/verification.py`**: Request authentication and cache integrity checks
- **`settings.py`**: Application configuration settings and defaults

### Database Architecture
- **SQLite with WAL mode**: High-concurrency database operations
- **Connection pooling**: Thread-local connections for performance
- **Transaction safety**: ACID compliance for cache operations
- **Schema management**: Automatic database initialization and migrations

## Configuration

### Client Credentials
On first run, the application will prompt you to enter your Hentai@Home credentials:
- **Client ID**: Your H@H client identifier (numeric)
- **Client Key**: Your H@H client key

The credentials will be automatically saved to `data/client_login` for future use.

Alternatively, you can manually create the `data/client_login` file with the format:
```
client_id-client_key
```
Example: `12345-abcdef123456789`

### SSL Certificates
SSL certificates are automatically downloaded and managed by the application:
- `client.crt` - SSL certificate (auto-downloaded)
- `client.key` - SSL private key (auto-generated)  
- `client.p12` - PKCS#12 bundle (auto-downloaded and converted)

### Database Configuration
The application uses SQLite for persistent storage:
- `pcache.db` - Main database file
- `pcache.db-shm` - Shared memory file (WAL mode)
- `pcache.db-wal` - Write-ahead log file (WAL mode)

### Configuration Files
The following files are automatically managed:
- `config/config.json` - Cached configuration for Gunicorn workers
- `config/gunicorn.pid` - Gunicorn master PID (cert reload via SIGUSR2)
- `client_login.example` - Example credential file format

### Application Settings
The `settings.py` file contains important configuration options:

```python
# Number of Gunicorn workers (default: 4)
workers = 4

# ZIP gallery downloads (default: True)
zip_downloaded = True

# Directory paths
data_dir = 'data'      # SSL certificates, login file, database
cache_dir = 'cache'    # Local hot-cache storage
log_dir = 'log'        # Application logs

# Local hot cache size limit in bytes (default: 10 GiB)
local_cache_limit_bytes = 10 * 1024 * 1024 * 1024

# S3-compatible durable cache (required)
s3_endpoint_url = 'http://127.0.0.1:9000'
s3_bucket = 'hath-cache'
s3_region = 'us-east-1'
s3_prefix = ''
s3_force_path_style = True
# Prefer HATH_S3_ACCESS_KEY / HATH_S3_SECRET_KEY for secrets

# Optional overrides (uncomment to use)
# log_level = 'DEBUG'   # Override log level
# hath_port = 443       # Override port from client page
override_port = False   # Use port override

# Security settings
disable_ip_check = False  # Disable IP address validation (use with caution)

# Proxy configuration (optional)
# download_proxy = 'socks5://user:password@127.0.0.1:1080'
# rpc_proxy = 'socks5://user:password@127.0.0.1:1080'
```

## Usage

### Development Mode
```bash
# Run with Gunicorn (recommended)
python run_gunicorn.py

# Direct WSGI execution
python wsgi.py
```

### Production Mode
```bash
# Production deployment with Gunicorn
python run_gunicorn.py

# The application will automatically:
# - Initialize the database
# - Set up logging
# - Configure worker coordination
# - Handle SSL certificates
```

### Testing and Maintenance
```bash
# Check application status
curl https://localhost:your_port/

# Monitor logs for troubleshooting
tail -f log/hath_client.log
tail -f log/hath_errors.log
```

### Environment Variables
```bash
export FLASK_ENV=production  # For production deployment
export HATH_DEBUG=1         # Enable debug logging (wired in run_gunicorn.py)
export HATH_S3_ACCESS_KEY=...
export HATH_S3_SECRET_KEY=...
# Optional: HATH_S3_ENDPOINT_URL, HATH_S3_BUCKET
# AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY are also accepted
```

### Proxy Configuration
The application supports proxy settings for both downloads and RPC communication. Configure in `settings.py`:

```python
# Example proxy configurations
download_proxy = 'socks5://127.0.0.1:1080'              # SOCKS5 proxy
download_proxy = 'http://proxy.example.com:8080'        # HTTP proxy
download_proxy = 'socks5://user:pass@127.0.0.1:1080'    # Authenticated SOCKS5

rpc_proxy = 'socks5://127.0.0.1:1080'                   # RPC proxy (separate from download)
```

Supported proxy types:
- `http://` - HTTP proxy
- `https://` - HTTPS proxy  
- `socks4://` - SOCKS4 proxy
- `socks5://` - SOCKS5 proxy (recommended)

## Directory Structure

```
py-hath/
├── hath/
│   ├── http/                # Flask app, /h/, /servercmd, and status routes
│   ├── cache.py             # Cache operations and file management
│   ├── object_store.py      # S3-compatible durable cache
│   ├── certs.py             # PKCS#12 download and PEM conversion
│   ├── config.py            # Config singleton and config.json
│   ├── db.py                # SQLite database operations
│   ├── download.py          # Gallery download management
│   ├── lifecycle.py         # Startup, still-alive, shutdown, Gunicorn reload
│   ├── logging.py           # Logging configuration
│   ├── rpc.py               # Server RPC communication
│   ├── storage.py           # Disk-space checks
│   ├── verification.py      # Request authentication
│   └── zip_compressor.py    # ZIP compression utility for gallery downloads
├── run_gunicorn.py         # Gunicorn production server launcher
├── wsgi.py                 # WSGI application entry point
├── gunicorn.conf.py        # Gunicorn configuration
├── settings.py             # Application configuration settings
├── requirements.txt        # Python dependencies
├── LICENSE                 # GPLv3 license
├── .gitignore             # Git ignore rules
├── config/                # Configuration files (auto-created)
├── data/                  # Configuration and certificates
│   ├── client_login       # Client credentials (auto-created)
│   ├── client_login.example # Example credentials file
│   ├── client.crt         # SSL certificate (auto-downloaded)
│   ├── client.key         # SSL private key (auto-generated)
│   ├── client.p12         # PKCS#12 bundle (auto-downloaded)
│   ├── pcache.db          # SQLite database (auto-created)
│   ├── pcache.db-shm      # SQLite shared memory (WAL mode)
│   ├── pcache.db-wal      # SQLite write-ahead log (WAL mode)
│   └── (runtime files created on first run)
├── config/                # Runtime configuration (auto-created)
│   ├── config.json        # Worker configuration cache
│   ├── gunicorn.pid       # Gunicorn PID file
│   └── hath-stats.sock    # Internal stats aggregator (Unix socket)
│   └── [xx]/              # Hash-organized directories (e.g., 6a/, 6b/, etc.)
│       └── [xx]/          # Secondary hash level
│           └── [files]    # Cached image files
├── download/              # Gallery downloads and ZIP archives
│   ├── [Gallery Name [ID-Resolution]]/  # Downloaded gallery directories
│   └── [Gallery Name [ID-Resolution]].zip  # Compressed gallery archives
├── log/                   # Application logs
│   ├── hath_client.log    # General application logs
│   ├── hath_errors.log    # Error logs
│   ├── hath_access.log    # HTTP access logs
│   ├── gunicorn_access.log # Gunicorn access logs
│   └── gunicorn_error.log # Gunicorn error logs
└── .git/                  # Git repository data
```

## API Endpoints

### Core Endpoints
- `GET /` - Health check and server status
- `GET /health` - Readiness probe (DB, disk, certificate). No per-worker metrics.
- `GET /status/<actkey>` - Authenticated aggregated snapshot (JSON) from the stats process
- `GET /metrics/<actkey>` - Authenticated Prometheus text (proxies the Unix-socket aggregator)
- `GET /dashboard/<actkey>` - Authenticated 24h HTML+SVG charts (in-memory, resets on restart)
- `GET /history/<actkey>` - Authenticated JSON of the same one-minute samples
- `POST /servercmd/<command>/<additional>/<time>/<key>` - Server command interface
- `GET /h/<fileid>/<additional>/<filename>` - Image serving endpoint

## Download Manager

The download manager provides automated gallery downloading capabilities for the H@H client. It operates as a background service that can be triggered via server commands.

### Features
- **Automated Gallery Downloads**: Continuously processes download queues from the H@H server
- **Multi-file Support**: Downloads complete galleries with all associated files
- **Hash Verification**: SHA1 hash validation for file integrity
- **Retry Logic**: Automatic retry with multiple download mirrors
- **ZIP Compression**: Individual gallery compression with automatic cleanup
- **Background Processing**: Non-blocking operation via separate threads and processes

### How It Works
1. **Queue Fetching**: Retrieves pending downloads from the H@H server
2. **Metadata Parsing**: Extracts gallery information and file lists
3. **File Downloads**: Downloads each file with hash verification and retry logic
4. **ZIP Creation**: Compresses completed galleries using `python -m hath.zip_compressor`
5. **Cleanup**: Removes original directories after successful compression
6. **Progress Tracking**: Marks galleries as downloaded to avoid reprocessing

### Server Commands
The download manager is triggered via the `start_downloader` server command:
- Server sends command to `/servercmd/start_downloader/<timestamp>/<key>`
- Download manager starts in background thread
- Processes all pending downloads until queue is empty

### Files and Structure
- **`hath/download.py`**: Main download logic and queue processing
- **`hath/zip_compressor.py`**: Individual gallery ZIP compression utility
- **`download/`**: Download directory for gallery files and ZIP archives

### Configuration
The download manager uses the existing H@H configuration:
- Client ID and key for server authentication
- Download directory path (defaults to `download/`)
- Retry logic and timeout settings
- Logging configuration

### Monitoring
Download progress is logged to the standard application logs:
- Gallery download start/completion events
- File download progress and errors
- ZIP compression status
- Server communication events

## Logging

The application maintains comprehensive logs in the `log/` directory:

### Log Files
- **hath_client.log**: General application events and operations
- **hath_errors.log**: Errors, warnings, and critical issues
- **hath_access.log**: HTTP request access logs
- **gunicorn_access.log**: Gunicorn server access logs (production)
- **gunicorn_error.log**: Gunicorn server error logs (production)

### Log Features
- Daily log rotation with automatic archiving
- Configurable log levels (DEBUG, INFO, WARNING, ERROR, CRITICAL)
- Structured logging format with timestamps
- Separate error tracking for debugging

## Performance Features

### Database-Driven Cache Management
- **SQLite with WAL Mode**: High-concurrency database operations
- **Connection Pooling**: Thread-local connections for optimal performance
- **Transaction Safety**: ACID compliance for all cache operations
- **Automatic Cleanup**: Scheduled cleanup of invalid and expired files
- **Hash-based Organization**: Two-level hash directory structure for efficient file lookup

### Advanced Caching
- **Integrity Verification**: Automatic validation of cached files
- **Storage Management**: Intelligent disk space allocation and monitoring
- **Concurrent Access**: Multi-threaded file serving with proper locking
- **Event-Driven Updates**: Real-time cache updates based on server events

### Performance Optimizations
- **Multi-process Architecture**: Gunicorn worker processes for scalability
- **Efficient File Serving**: Direct file serving with proper HTTP headers
- **Connection Pooling**: Persistent connections for server communication
- **Configuration Caching**: Singleton pattern for configuration access
- **Background Processing**: Non-blocking background tasks for maintenance

## Monitoring and Health Checks

### Built-in Monitoring
- **Database Health**: Connection status and transaction monitoring
- **Cache Integrity**: Automated verification of cached files
- **Server Connectivity**: Regular heartbeat checks with H@H servers
- **SSL Certificate Status**: Automatic certificate validation and renewal
- **Background Task Coordination**: Multi-process task synchronization
- **Storage Monitoring**: Disk space utilization tracking

### Health Check Endpoints
- `GET /` - Basic health check and server status
- `GET /health` - DB, disk, and certificate readiness (no per-worker counters)
- `GET /status/<actkey>` - Aggregated JSON snapshot from `config/hath-stats.sock`
- `GET /metrics/<actkey>` - Prometheus text via the same aggregator (HTTPS scrape with actkey)
- `GET /dashboard/<actkey>` - Server-rendered SVG of last-24h per-minute rates
- `GET /history/<actkey>` - JSON `{samples: [...]}` (up to 1440 points)

Workers flush counter deltas to the stats process over the Unix socket about every 10 seconds. The stats process samples those totals once per minute into an in-memory ring (lost on restart). Prometheus can also scrape the socket directly:

```bash
curl --unix-socket config/hath-stats.sock http://hath/metrics
curl --unix-socket config/hath-stats.sock http://hath/dashboard
```

The actkey for `/status`, `/metrics`, `/dashboard`, and `/history` is SHA-1 of `hentai@home-status-{client_id}`.

### Event System
- Centralized event management for component coordination
- Real-time status updates across managers
- Automatic error recovery and notification

## Troubleshooting

### Common Issues

1. **Database Connection Problems**: 
   - Check file permissions on `data/pcache.db*` files
   - Ensure WAL mode is supported (SQLite 3.7+)
   - Verify database directory has write permissions

2. **SSL Certificate Problems**: 
   - Certificates are automatically downloaded - check network connectivity
   - Verify `data/` directory permissions
   - Check firewall settings for HTTPS connections

3. **Cache Validation Errors**: 
   - Run verification manager to check cache integrity
   - Check static range configuration in logs
   - Verify file permissions on cache directories

4. **Server Connection Issues**: 
   - Verify network connectivity and firewall settings
   - Check client credentials in `data/client_login`
   - Monitor RPC communication in logs

5. **Background Task Conflicts**: 
   - Check for stale lock files
   - Verify proper shutdown of previous instances
   - Monitor event manager coordination

### Debug Mode
Enable comprehensive debug logging:
```bash
export HATH_DEBUG=1
python run_gunicorn.py
```

### Database Troubleshooting
```bash
# Check database integrity (if needed)
sqlite3 data/pcache.db "PRAGMA integrity_check;"

# Check database WAL mode
sqlite3 data/pcache.db "PRAGMA journal_mode;"
```

## Development

### Architecture Overview
The application follows a modular architecture with clear separation of concerns:

### Core Modules
- **`hath/http/`**: Flask application factory with routing and request handling
- **`hath/config.py`**: Config dataclass singleton (`get_config()`)
- **`hath/db.py`**: SQLite database operations with connection pooling and WAL mode
- **`settings.py`**: Application configuration settings and defaults

### Package Modules
- **`hath/lifecycle.py`**: Coordinates background tasks, shutdown, and Gunicorn reload
- **`hath/cache.py`**: Handles cache operations, S3 promote, file management, and cleanup
- **`hath/object_store.py`**: S3-compatible durable cache put/get/list/delete
- **`hath/download.py`**: Manages gallery downloads, ZIP compression, and queue processing
- **`hath/logging.py`**: Logging configuration with file output and structured logs
- **`hath/rpc.py`**: Server communication, RPC calls, and protocol handling
- **`hath/storage.py`**: Disk-space checks for the cache directory
- **`hath/verification.py`**: Request authentication and cache integrity checks

### Key Features
- **Thread Safety**: All managers are designed for multi-threaded operation
- **Database Integration**: Persistent storage with ACID compliance
- **Event-Driven Architecture**: Loose coupling through centralized event system
- **Configuration Management**: Singleton pattern with automatic reloading
- **Error Handling**: Comprehensive error handling and recovery mechanisms

### Development Setup
```bash
# Clone the repository
git clone <repository-url>
cd py-hath

# Set up virtual environment (recommended)
python -m venv env
source env/bin/activate  # On Windows: env\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run in development mode
python run_gunicorn.py
```

## Security

### Features
- SSL/TLS encryption for all communications
- PKCS#12 certificate support
- Secure key management
- Request validation and authentication
- Protected server command interface
- IP address validation (configurable)
- Proxy support for network isolation

### Best Practices
- Keep client credentials secure and up-to-date
- Monitor logs for suspicious activity
- Use production servers (Gunicorn) for deployment
- Implement proper firewall rules
- Configure proxy settings if needed for network isolation
- Certificates are automatically managed - no manual intervention needed
- Review and configure `settings.py` before deployment

## License

This project is licensed under the GNU General Public License v3.0 (GPLv3). See the [LICENSE](LICENSE) file for the full license text.

### What this means:
- You are free to use, modify, and distribute this software
- Any modifications or derivative works must also be licensed under GPLv3
- You must include the license and copyright notice with any distribution
- There is no warranty provided with this software

Users are responsible for compliance with all applicable terms of service and legal requirements.

## Contributing

This is an independent implementation. For improvements and bug reports, please follow standard GitHub contribution practices.

## Support

This is an independent implementation. For official Hentai@Home support, please refer to the official Hentai@Home documentation and community resources.

For issues specific to this Python implementation, please check the logs and ensure proper configuration before seeking assistance.
