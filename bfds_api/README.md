# BFDS FalconEye — Flask API Connector

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![Flask](https://img.shields.io/badge/Flask-3.0%2B-green)
![SQL Server](https://img.shields.io/badge/SQL%20Server-2016%2B-orange)

Bridges **login.html / app.html** (bfdsUI) to your SQL Server database
(`bank_fraud_detection_db`).

---

## 📋 Prerequisites

| Tool | Minimum version |
|---|---|
| Python | 3.9+ |
| SQL Server | 2016+ (or Azure SQL) |
| ODBC Driver for SQL Server | 17 or 18 |

Install the ODBC driver:
- **Windows** — [Microsoft download page](https://learn.microsoft.com/sql/connect/odbc/download-odbc-driver-for-sql-server)
- **Ubuntu/Debian** — `sudo apt-get install -y msodbcsql17`
- **macOS (Homebrew)** — `brew install msodbcsql17`

---

## 🚀 Installation & Setup

### 1. Database Setup

Run the `project_script.sql` file in SQL Server Management Studio (SSMS). This single script includes:
- Database table creation
- Sample data insertion
- Authentication setup with roles
- Fraud detection rules (geographic impossibility, structuring patterns)
- Triggers and stored procedures

### 2. API Setup

```bash
# Navigate to the API folder
cd bfds_api

# Create & activate a virtual environment
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Configure the database connection
cp .env.example .env
# → Edit .env with your SQL Server host, credentials, and a strong JWT_SECRET
```

**Edit `.env` with your settings:**
```
DB_SERVER=localhost
DB_NAME=bank_fraud_detection_db
DB_USER=your_username
DB_PASSWORD=your_password
DB_TRUSTED=no
JWT_SECRET=generate_a_strong_random_string_here
CORS_ORIGINS=*
UI_FOLDER=../bfdsUI
```

### 3. Start the API

```bash
python app.py
# → Listening on http://localhost:5000
```

### 4. Access the UI

**Option 1: Direct file access**
- Open `../bfdsUI/login.html` in your browser

**Option 2: Local web server**
```bash
# From the DataBaseProject folder:
python -m http.server 8080
# Then visit http://localhost:8080/bfdsUI/login.html
```

---

## 🌐 Serving the HTML files

The Flask API can serve the HTML files directly. The UI folder path is configured via the `UI_FOLDER` environment variable (defaults to `../bfdsUI`).

Open **bfdsUI/login.html** and **bfdsUI/app.html** through any web server that
runs on the same origin as the API, OR keep the API at `http://localhost:5000`
and open the HTML files directly in your browser. CORS is enabled for all
origins by default (restrict it in production via the `CORS` call in `app.py`).

The login page already calls `fetch('/api/auth/login', ...)`, so it works
out-of-the-box when both files are served from the same server at port 5000.

If you open the HTML as a `file://` URL you'll need a small local web server:

```bash
# From the DataBaseProject folder:
python -m http.server 8080
# Then visit http://localhost:8080/bfdsUI/login.html
```

And point the API at `http://localhost:5000`.

---

## 🔌 API Reference

### Authentication

| Method | Path | Auth | Body / Params |
|--------|------|------|---------------|
| `POST` | `/api/auth/login` | ❌ | `{ username, password, role? }` |

Returns `{ token, user, expires_in_minutes }`.
Pass the token as `Authorization: Bearer <token>` on every subsequent request.

### Core Tables

| Method | Path | Notes |
|--------|------|-------|
| `GET` | `/api/dashboard/summary` | Aggregated counts & totals |
| `GET` | `/api/transactions` | `?status=completed\|reversed\|declined\|pending` |
| `GET` | `/api/transactions/audit-log` | Transaction history |
| `GET` | `/api/alerts` | `?status=open\|acknowledged\|...` `&type=impossible_travel\|...` |
| `GET` | `/api/users` | `?status=active\|suspended\|closed` `&risk_profile=low\|medium\|high` |
| `GET` | `/api/cards` | `?type=credit\|debit\|prepaid` `&status=active\|blocked\|expired` |
| `GET` | `/api/merchants` | `?blacklisted=1\|0` |
| `GET` | `/api/devices` | `?trusted=1\|0` |
| `GET` | `/api/locations` | Known user locations |
| `GET` | `/api/authentication` | `?role=super_admin\|...` `&active=1\|0` — admin only |
| `GET` | `/api/auth/audit-log` | `?status=success\|failure` `&event_type=login_failure\|...` — admin only |

### Reports

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/reports/geo_impossibility` | Rule 1 alerts |
| `GET` | `/api/reports/structuring` | Rule 2 alerts |
| `GET` | `/api/reports/high_risk` | Rule 3 alerts |
| `GET` | `/api/reports/open_alerts` | All open alerts |
| `GET` | `/api/reports/transaction_summary` | Volume by status |
| `GET` | `/api/reports/high_risk_users` | High-risk users + alert count |

### Mutations

| Method | Path | Notes |
|--------|------|-------|
| `PUT` | `/api/<resource>/<id>` | Partial update — only whitelisted fields |
| `POST` | `/api/<resource>` | Create new record — admin/compliance only |

**Updatable fields per resource:**

| Resource | Allowed fields |
|---|---|
| `transactions` | `transaction_status`, `investigation_notes` |
| `alerts` | `alert_status`, `investigation_notes` |
| `users` | `account_status`, `risk_profile`, `phone` |
| `cards` | `card_status`, `daily_limit`, `monthly_limit`, `reported_lost_at` |
| `merchants` | `is_blacklisted`, `risk_score`, `fraud_report_count` |
| `devices` | `is_trusted`, `device_name` |
| `authentication` | `is_active`, `role`, `failed_attempts`, `locked_until`, `must_change_password` |

### Health Check

```
GET /api/health   →  { status, db, timestamp }
```

---

## 📁 Project Structure

```
bfds_api/
├── app.py           ← Flask API (this file)
├── requirements.txt
├── .env.example     ← Copy to .env and fill in your values
└── README.md

DataBaseProject/
├── project_script.sql    ← Complete database setup (tables, data, triggers, rules)
├── bfdsUI/
│   ├── login.html
│   └── app.html
├── .gitignore
├── LICENSE
├── CONTRIBUTING.md
└── README.md
```

---

## 🔒 Security Notes for Production

1. **Set strong JWT_SECRET** — 32+ random characters
2. **Lock down CORS origins** — Replace `"*"` with your frontend URL in `app.py`
3. **Use dedicated SQL login** — Minimal permissions, avoid `sa` account
4. **Run behind reverse proxy** — nginx / Gunicorn, do not expose Flask's dev server
5. **Enable HTTPS** — SSL/TLS encryption for all traffic
6. **Environment variables** — Never commit `.env` to version control
7. **Database encryption** — Enable TDE for sensitive data at rest

---

## 🛠️ Troubleshooting

### API won't start
- Verify ODBC driver is installed
- Check database connection in `.env`
- Ensure SQL Server is running and accessible
- Check that the database name matches in `.env`

### Login fails
- Verify user exists in `authentication` table
- Check password hash matches bcrypt format
- Ensure user account is active (`is_active=1`)
- Check if account is locked due to failed attempts

### Alerts not generating
- Verify triggers are enabled in SQL Server
- Check that fraud detection rules are deployed
- Review SQL Server Agent job logs (if using scheduled jobs)
- Test with `TestCaseQuery.sql`

### UI not loading
- Ensure API is running on port 5000
- Check browser console for CORS errors
- Verify API base URL in HTML files
- Check that UI_FOLDER path is correct in `.env`

### Database connection errors
- Verify SQL Server is accepting connections
- Check firewall settings for SQL Server port (1433)
- Ensure correct authentication mode (Windows vs SQL)
- Test connection with SQL Server Management Studio

---

## 📝 Development Workflow

### Making API Changes
1. Update `app.py` with new endpoints or logic
2. Test endpoints with Postman or curl
3. Update this README if API changes affect documentation
4. Increment version in `requirements.txt` if dependencies change

### Adding New Endpoints
1. Define the route in `app.py` with appropriate method (GET/POST/PUT)
2. Add database queries using the `query()` or `execute()` helper functions
3. Implement proper error handling and logging
4. Add the endpoint to the API reference section of this README
5. Test with various input scenarios

### Database Schema Changes
1. Update relevant SQL script in parent directory
2. Test in development environment
3. Update API queries if schema changes affect data access
4. Document changes in the main project README

---

## 🧪 Testing

### Testing API Endpoints
```bash
# Test health check
curl http://localhost:5000/api/health

# Test login
curl -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"password"}'

# Test with authentication token
curl http://localhost:5000/api/dashboard/summary \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### Testing Database Connection
```python
# Test ODBC connection
import pyodbc
conn = pyodbc.connect(
    'DRIVER={ODBC Driver 17 for SQL Server};'
    'SERVER=localhost;'
    'DATABASE=bank_fraud_detection_db;'
    'Trusted_Connection=yes;'
)
cursor = conn.cursor()
cursor.execute("SELECT @@VERSION")
print(cursor.fetchone())
```

---

## 📊 Monitoring & Logging

The API includes built-in logging for:
- Request/response logging
- Database query errors
- Authentication events
- API errors and exceptions

Logs are output to the console and can be configured to write to files in production.

---

## 🔧 Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `DB_SERVER` | SQL Server hostname | localhost |
| `DB_NAME` | Database name | bank_fraud_detection_db |
| `DB_USER` | SQL username | (none) |
| `DB_PASSWORD` | SQL password | (none) |
| `DB_TRUSTED` | Use Windows Auth | no |
| `JWT_SECRET` | JWT signing key | (required) |
| `CORS_ORIGINS` | Allowed CORS origins | * |
| `UI_FOLDER` | Path to UI files | ../bfdsUI |
