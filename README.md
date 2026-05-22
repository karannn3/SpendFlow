# SpendFlow Expense Tracker

A Flask SaaS-style expense tracker designed for Vercel deployment with hosted Postgres.

## Vercel Architecture

- Flask app exported from `app.py`
- Postgres in production through `DATABASE_URL`
- Local SQLite fallback through `spendflow.db`
- CSRF token validation on POST requests
- Password hashing with Werkzeug
- Login attempt rate limiting
- Per-user private expenses and budgets

## Deploy On Vercel

1. Push this project to GitHub.
2. Create a free Postgres database with Supabase or Neon.
3. Copy the database connection string.
4. Import the GitHub repo into Vercel.
5. Add environment variables in Vercel:

```text
SECRET_KEY=use-a-long-random-secret
DATABASE_URL=your-postgres-connection-string
FLASK_ENV=production
ENABLE_DEMO_SEED=false
```

6. Deploy.

## Run Locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

Without `DATABASE_URL`, the app creates a local `spendflow.db` SQLite database.

## Features

- Register, login, logout, and account settings
- Hashed passwords and password confirmation
- Per-user private expenses
- Add, delete, search, filter, and export expenses
- Category budgets
- Monthly spend chart
- Category allocation bars
- Recurring expense flag
- Demo seed mode through `ENABLE_DEMO_SEED=true`

