# Library Management System

A full-stack, rule-driven Library Management System built with FastAPI, SQLite, and vanilla HTML, CSS, and JavaScript. This project was built during my Build Club and operates strictly on deterministic programming logic, transactional SQLite queries, and role-based access control without any AI dependencies or external API keys.

## Features

- **Role-Based Access Control**
  - **Administrator**: First-run setup, staff account management (`admin` and `librarian`), full catalog, member, and circulation management.
  - **Librarian**: Manage book inventory, register and update members, issue and return books, track overdue records and fines.
  - **Member**: Self-registration, browse and search book availability, and view personal active loans, borrowing history, and accrued fines.
- **Catalog Management**
  - Add, edit, and delete books with duplicate-ISBN protection and copy-count validation.
  - Search by title, author, ISBN, or category; filter by category and availability; sort by title, author, available copies, or newest additions.
  - Safeguards prevent deleting books that have active loans or existing borrowing history.
- **Member Management**
  - Register and update members (`Active` / `Suspended`) with unique member codes (`MEM-1001`, etc.) and email uniqueness enforcement.
  - Link self-registered member user accounts automatically to their library member records.
- **Circulation and Overdue Fine Engine**
  - Transactional SQLite `BEGIN IMMEDIATE` issue and return operations prevent double-borrowing, issuing out-of-stock books, or issuing to suspended members.
  - Configurable loan period (`DEFAULT_LOAN_DAYS`, default `14`) and daily overdue fine rate (`FINE_PER_DAY`, default `$0.50/day`).
- **Security**
  - Passwords hashed with salted `scrypt` (`hashlib.scrypt`) and verified in constant time.
  - Signed `HttpOnly`, `SameSite=Lax` session cookies validated against database account status on every request.
  - Parameterized SQLite queries with foreign-key enforcement (`PRAGMA foreign_keys = ON`).
  - Strict Content Security Policy (`script-src 'self'`), Origin verification, JSON content-type enforcement on mutations, HTML output escaping, and auth rate limiting.

## Tech Stack

- **Backend**: Python 3.12, FastAPI, Uvicorn, Pydantic v2, SQLite (`sqlite3`)
- **Frontend**: Semantic HTML5, Vanilla CSS, Vanilla ES6+ JavaScript (no external CDN scripts)
- **Testing**: Pytest, HTTPX / FastAPI `TestClient`

## Project Structure

```text
.
├── app/
│   ├── __init__.py
│   ├── auth.py          # Password hashing, signed HttpOnly cookies, RBAC, rate limiting
│   ├── config.py        # Environment variable configuration
│   ├── db.py            # SQLite schema, constraints, fine calculation, catalog seed
│   ├── init_admin.py    # Interactive CLI initial administrator bootstrap script
│   ├── main.py          # FastAPI app, security headers/CSP, static file serving
│   ├── routes.py        # Auth, catalog, members, circulation, and member self-service APIs
│   └── schemas.py       # Pydantic validation schemas
├── frontend/
│   ├── app.js           # Client application logic and DOM rendering
│   ├── index.html       # Semantic UI layout and native modal dialogs
│   └── style.css        # Responsive styles and accessible focus/table rules
├── tests/
│   └── test_library_system.py
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## Setup and Running Locally

1. **Create and activate a virtual environment**

   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   ```

   On macOS/Linux:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

2. **Install dependencies**

   ```bash
   pip install -r requirements.txt
   ```

3. **Configure environment variables**

   ```bash
   cp .env.example .env
   ```

   Update `SESSION_SECRET` in `.env` with a strong random value (for example generated via `python -c "import secrets; print(secrets.token_urlsafe(48))"`).
   In shared or cloud deployments, set `ADMIN_SETUP_TOKEN` in `.env` before starting the server so initial administrator creation is protected.

4. **Start the application**

   ```bash
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```

5. **Complete Initial Administrator Setup**

   - Open `http://127.0.0.1:8000` in your browser. When no administrator exists yet, the application presents the one-time **Initial Administrator Setup** screen.
   - Or initialize the administrator from the terminal before starting the server:

     ```bash
     python -m app.init_admin
     ```

   No default production credentials are embedded in the repository.

## Running Tests

```bash
pytest -v
```

## Production Notes

- Serve the application behind an HTTPS reverse proxy and set `COOKIE_SECURE=true` in `.env`.
- Set `ALLOWED_ORIGINS` to your exact deployment origin(s).
- Configure a persistent volume or backup strategy for the SQLite database file configured by `DB_PATH`.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
