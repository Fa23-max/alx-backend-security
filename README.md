# ALX Backend Security - IP Tracking System

A comprehensive Django-based IP tracking and security monitoring system with advanced features for request logging, IP blocking, geolocation tracking, rate limiting, and anomaly detection.

## Features

### ✅ Core IP Tracking
- **Request Logging**: Automatically logs all incoming requests with IP addresses, timestamps, paths, and HTTP methods
- **IP Blocking**: Block malicious IP addresses with reason tracking and management commands
- **Geolocation Tracking**: Track geographical location of requests with intelligent caching (24-hour cache)
- **Rate Limiting**: Configurable rate limits for different endpoints (10 req/min authenticated, 5 req/min anonymous)
- **Anomaly Detection**: Automated detection of suspicious patterns and high-risk behaviors

### 🛡️ Security Features
- Middleware-based IP blocking (returns 403 Forbidden for blocked IPs)
- Rate limiting on sensitive endpoints (login, admin, API)
- Suspicious IP flagging based on:
  - High request rates (>100 requests/hour)
  - Sensitive path access patterns
  - Unusual geolocation patterns
  - Multiple failed login attempts

### 📊 Analytics & Monitoring
- Comprehensive admin interface for managing all security data
- Real-time dashboard with security metrics
- Automated daily and hourly reports
- Celery-based background tasks for anomaly detection

## Installation

1. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

2. **Run Database Migrations**:
   ```bash
   python manage.py makemigrations
   python manage.py migrate
   ```

3. **Create Superuser**:
   ```bash
   python manage.py createsuperuser
   ```

4. **Start Redis** (for Celery and caching):
   ```bash
   redis-server
   ```

5. **Start Celery Worker** (in separate terminal):
   ```bash
   celery -A celery_app worker --loglevel=info
   ```

6. **Start Celery Beat** (in separate terminal):
   ```bash
   celery -A celery_app beat --loglevel=info
   ```

7. **Run Django Server**:
   ```bash
   python manage.py runserver
   ```

## Usage

### Management Commands

**Block an IP address**:
```bash
python manage.py block_ip 192.168.1.100 --reason "Malicious activity detected"
```

**Unblock an IP address**:
```bash
python manage.py block_ip 192.168.1.100 --unblock
```

**List all blocked IPs**:
```bash
python manage.py block_ip --list
```

### API Endpoints

- `GET /` - Home page
- `GET /login/` - Login page (rate limited: 5/min)
- `GET /dashboard/` - Security dashboard (rate limited: 10/min)
- `GET /suspicious-ips/` - View suspicious IPs
- `GET /api/logs/` - API to get request logs (rate limited: 20/min)
- `POST /api/block-ip/` - API to block IPs (rate limited: 5/min)

### Admin Interface

Access the admin interface at `/admin/` to manage:
- Request logs
- Blocked IPs
- Suspicious IPs
- Geolocation cache

## Models

### RequestLog
- `ip_address`: IP address of the request
- `timestamp`: When the request was made
- `path`: Request path
- `country`: Country from geolocation
- `city`: City from geolocation
- `user_agent`: Browser user agent
- `method`: HTTP method

### BlockedIP
- `ip_address`: Blocked IP address
- `reason`: Reason for blocking
- `blocked_at`: When it was blocked
- `blocked_by`: Who blocked it
- `is_active`: Whether the block is active

### SuspiciousIP
- `ip_address`: Flagged IP address
- `reason`: Type of suspicious activity
- `details`: Additional details
- `flagged_at`: When it was flagged
- `request_count`: Number of requests
- `is_resolved`: Whether it's been resolved

## Configuration

### Rate Limiting
Configure in `settings.py`:
- `RATELIMIT_ENABLE = True`
- Different rates for different endpoints

### Celery Tasks
- **Anomaly Detection**: Runs hourly to detect suspicious patterns
- **Log Cleanup**: Runs daily to clean old logs (30+ days)
- **Security Reports**: Generates daily security reports

### Caching
- Uses Django's cache framework for geolocation data
- 24-hour cache timeout for geolocation results
- Database-backed cache with expiration

## Security Considerations

1. **API Keys**: The system uses free geolocation APIs. For production, consider using paid services with API keys.
2. **Rate Limiting**: Adjust rate limits based on your application's needs.
3. **Log Retention**: Configure appropriate log retention policies.
4. **Redis Security**: Secure your Redis instance in production.

## Development

The system is designed to be modular and extensible. Key components:

- **Middleware**: `ip_tracking/middleware.py` - Core request processing
- **Models**: `ip_tracking/models.py` - Database models
- **Tasks**: `ip_tracking/tasks.py` - Background processing
- **Admin**: `ip_tracking/admin.py` - Admin interface customization
- **Views**: `ip_tracking/views.py` - Web interface and APIs

## License

This project is part of the ALX Backend Security curriculum.