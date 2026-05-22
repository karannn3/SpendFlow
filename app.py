from __future__ import annotations

import csv
import os
import secrets
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from functools import wraps
from io import StringIO
from pathlib import Path
from typing import Any, Callable, Iterator, TypeVar

from flask import (
    Flask,
    Response,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

try:
    from flask_wtf.csrf import CSRFError, generate_csrf, validate_csrf as validate_wtf_csrf
except ImportError:
    CSRFError = None
    generate_csrf = None
    validate_wtf_csrf = None


app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-expense-tracker-secret")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production",
    ENABLE_DEMO_SEED=os.environ.get("ENABLE_DEMO_SEED", "").lower() in {"1", "true", "yes"},
)

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
LOCAL_DB = Path(os.environ.get("LOCAL_DB_PATH", "spendflow.db"))
RouteHandler = TypeVar("RouteHandler", bound=Callable[..., object])


@dataclass
class User:
    id: int
    name: str
    email: str
    password_hash: str
    created_at: str


@dataclass
class Expense:
    id: int
    user_id: int
    date: date
    category: str
    description: str
    amount: float
    merchant: str
    recurring: bool


@dataclass
class Budget:
    id: int
    user_id: int
    category: str
    monthly_limit: float


class Database:
    def __init__(self) -> None:
        self.is_postgres = DATABASE_URL.startswith(("postgres://", "postgresql://"))

    @contextmanager
    def connect(self) -> Iterator[Any]:
        if self.is_postgres:
            import psycopg
            from psycopg.rows import dict_row

            with psycopg.connect(DATABASE_URL, row_factory=dict_row) as connection:
                yield connection
        else:
            connection = sqlite3.connect(LOCAL_DB)
            connection.row_factory = sqlite3.Row
            try:
                yield connection
            finally:
                connection.close()

    def execute(self, query: str, params: tuple[Any, ...] = ()) -> None:
        with self.connect() as connection:
            connection.execute(self.sql(query), params)
            connection.commit()

    def query_all(self, query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(self.sql(query), params).fetchall()
        return [dict(row) for row in rows]

    def query_one(self, query: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        rows = self.query_all(query, params)
        return rows[0] if rows else None

    def insert(self, query: str, params: tuple[Any, ...] = ()) -> int:
        with self.connect() as connection:
            if self.is_postgres:
                row = connection.execute(self.sql(query), params).fetchone()
                connection.commit()
                return int(row["id"])

            cursor = connection.execute(self.sql(query), params)
            connection.commit()
            return int(cursor.lastrowid)

    def sql(self, query: str) -> str:
        query = query.strip()
        if self.is_postgres:
            return query.replace("?", "%s")
        return query.replace(" RETURNING id", "")


db = Database()


def init_db() -> None:
    if db.is_postgres:
        statements = [
            """
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS expenses (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                date TEXT NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                amount REAL NOT NULL,
                merchant TEXT NOT NULL,
                recurring BOOLEAN NOT NULL DEFAULT FALSE
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS budgets (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                category TEXT NOT NULL,
                monthly_limit REAL NOT NULL,
                UNIQUE(user_id, category)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS login_attempts (
                id SERIAL PRIMARY KEY,
                email TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                attempted_at TEXT NOT NULL,
                success BOOLEAN NOT NULL
            )
            """,
        ]
    else:
        statements = [
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS expenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                date TEXT NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                amount REAL NOT NULL,
                merchant TEXT NOT NULL,
                recurring INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS budgets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                category TEXT NOT NULL,
                monthly_limit REAL NOT NULL,
                UNIQUE(user_id, category),
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                attempted_at TEXT NOT NULL,
                success INTEGER NOT NULL
            )
            """,
        ]

    for statement in statements:
        db.execute(statement)


@app.before_request
def prepare_request() -> None:
    init_db()


@app.context_processor
def inject_template_helpers() -> dict[str, Any]:
    return {"current_user": current_user(), "csrf_token": csrf_token()}


@app.template_filter("money")
def format_money(amount: float) -> str:
    return f"${amount:,.2f}"


def current_user() -> User | None:
    user_id = session.get("user_id")
    if not isinstance(user_id, int):
        return None
    return find_user_by_id(user_id)


def login_required(handler: RouteHandler) -> RouteHandler:
    @wraps(handler)
    def wrapper(*args, **kwargs):
        if not current_user():
            flash("Sign in to continue.", "error")
            return redirect(url_for("login"))
        return handler(*args, **kwargs)

    return wrapper  # type: ignore[return-value]


def csrf_token() -> str:
    if generate_csrf:
        return str(generate_csrf())

    token = session.get("csrf_token")
    if not isinstance(token, str):
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def validate_csrf() -> None:
    if request.method != "POST":
        return
    form_token = request.form.get("csrf_token", "")
    if validate_wtf_csrf:
        validate_wtf_csrf(form_token)
        return

    if not secrets.compare_digest(form_token, csrf_token()):
        abort(400)


if CSRFError:
    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        flash("Your form expired. Please try again.", "error")
        return redirect(request.referrer or url_for("dashboard"))


@app.before_request
def protect_posts() -> None:
    validate_csrf()


@app.route("/")
@login_required
def dashboard():
    user = current_user()
    assert user is not None

    filters = {
        "category": request.args.get("category", "").strip(),
        "month": request.args.get("month", "").strip(),
        "query": request.args.get("query", "").strip(),
        "start_date": request.args.get("start_date", "").strip(),
        "end_date": request.args.get("end_date", "").strip(),
    }
    expenses = get_user_expenses(user.id)
    filtered = filter_expenses(expenses, filters)
    budgets = get_user_budgets(user.id)

    return render_template(
        "dashboard.html",
        expenses=filtered,
        all_expenses=expenses,
        budgets=budgets,
        budget_status=budget_status(filtered, budgets),
        categories=sorted({expense.category for expense in expenses} | {budget.category for budget in budgets}),
        filters=filters,
        total_spend=sum(expense.amount for expense in filtered),
        average_spend=average([expense.amount for expense in filtered]),
        largest_expense=max((expense.amount for expense in filtered), default=0),
        recurring_count=sum(1 for expense in filtered if expense.recurring),
        category_totals=category_totals(filtered),
        monthly_totals=monthly_totals(expenses),
        today=date.today().isoformat(),
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        ip_address = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0]

        if login_is_limited(email, ip_address):
            flash("Too many login attempts. Try again in 15 minutes.", "error")
            return redirect(url_for("login"))

        user = find_user_by_email(email)
        success = bool(user and check_password_hash(user.password_hash, password))
        record_login_attempt(email, ip_address, success)

        if user and success:
            session.clear()
            session["user_id"] = user.id
            csrf_token()
            flash("Welcome back.", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.", "error")

    return render_template("auth.html", mode="login")


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user():
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name:
            flash("Name is required.", "error")
        elif not email:
            flash("Email is required.", "error")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
        elif password != confirm_password:
            flash("Passwords do not match.", "error")
        elif find_user_by_email(email):
            flash("An account already exists for that email.", "error")
        else:
            user = create_user(name, email, password)
            session.clear()
            session["user_id"] = user.id
            csrf_token()
            flash("Account created.", "success")
            return redirect(url_for("dashboard"))

    return render_template("auth.html", mode="register")


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    user = current_user()
    assert user is not None

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name:
            flash("Name is required.", "error")
        elif password and len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
        elif password and password != confirm_password:
            flash("Passwords do not match.", "error")
        else:
            update_user(user.id, name, password or None)
            flash("Profile updated.", "success")
            return redirect(url_for("settings"))

    return render_template("settings.html")


@app.post("/logout")
@login_required
def logout():
    session.clear()
    flash("Signed out.", "success")
    return redirect(url_for("login"))


@app.post("/expenses")
@login_required
def create_expense():
    user = current_user()
    assert user is not None

    expense_date = parse_date(request.form.get("date", ""))
    category = clean_required(request.form.get("category", ""), "Category")
    description = clean_required(request.form.get("description", ""), "Description")
    merchant = request.form.get("merchant", "").strip() or "Unassigned"
    amount = parse_amount(request.form.get("amount", ""))
    recurring = request.form.get("recurring") == "on"

    if not expense_date or not category or not description or amount is None:
        return redirect(url_for("dashboard"))

    db.insert(
        """
        INSERT INTO expenses (user_id, date, category, description, amount, merchant, recurring)
        VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id
        """,
        (user.id, expense_date.isoformat(), category, description, amount, merchant, recurring),
    )
    flash("Expense added.", "success")
    return redirect(url_for("dashboard"))


@app.post("/expenses/<int:expense_id>/delete")
@login_required
def delete_expense(expense_id: int):
    user = current_user()
    assert user is not None

    db.execute("DELETE FROM expenses WHERE id = ? AND user_id = ?", (expense_id, user.id))
    flash("Expense deleted.", "success")
    return redirect(url_for("dashboard"))


@app.post("/budgets")
@login_required
def save_budget():
    user = current_user()
    assert user is not None

    category = clean_required(request.form.get("category", ""), "Category")
    monthly_limit = parse_amount(request.form.get("monthly_limit", ""))
    if not category or monthly_limit is None:
        return redirect(url_for("dashboard"))

    existing = db.query_one(
        "SELECT id FROM budgets WHERE user_id = ? AND category = ?",
        (user.id, category),
    )
    if existing:
        db.execute(
            "UPDATE budgets SET monthly_limit = ? WHERE id = ? AND user_id = ?",
            (monthly_limit, existing["id"], user.id),
        )
    else:
        db.insert(
            """
            INSERT INTO budgets (user_id, category, monthly_limit)
            VALUES (?, ?, ?) RETURNING id
            """,
            (user.id, category, monthly_limit),
        )
    flash("Budget saved.", "success")
    return redirect(url_for("dashboard"))


@app.post("/budgets/<int:budget_id>/delete")
@login_required
def delete_budget(budget_id: int):
    user = current_user()
    assert user is not None

    db.execute("DELETE FROM budgets WHERE id = ? AND user_id = ?", (budget_id, user.id))
    flash("Budget deleted.", "success")
    return redirect(url_for("dashboard"))


@app.get("/export.csv")
@login_required
def export_expenses():
    user = current_user()
    assert user is not None

    expenses = filter_expenses(
        get_user_expenses(user.id),
        {
            "category": request.args.get("category", "").strip(),
            "month": request.args.get("month", "").strip(),
            "query": request.args.get("query", "").strip(),
            "start_date": request.args.get("start_date", "").strip(),
            "end_date": request.args.get("end_date", "").strip(),
        },
    )
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["date", "category", "merchant", "description", "amount", "recurring"])
    for expense in expenses:
        writer.writerow(
            [
                expense.date.isoformat(),
                expense.category,
                expense.merchant,
                expense.description,
                f"{expense.amount:.2f}",
                "yes" if expense.recurring else "no",
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=spendflow-expenses.csv"},
    )


@app.post("/demo/seed")
@login_required
def seed_demo_data():
    if os.environ.get("ENABLE_DEMO_SEED", "").lower() not in {"1", "true", "yes"}:
        abort(404)

    user = current_user()
    assert user is not None
    samples = [
        ("2026-05-01", "Software", "Figma", "Design subscription", 15.00, True),
        ("2026-05-03", "Marketing", "Ad Studio", "Launch campaign", 120.00, False),
        ("2026-05-08", "Operations", "Workspace", "Team supplies", 64.25, False),
        ("2026-05-15", "Software", "Vercel", "Hosting", 20.00, True),
    ]
    for item in samples:
        db.insert(
            """
            INSERT INTO expenses (user_id, date, category, merchant, description, amount, recurring)
            VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id
            """,
            (user.id, *item),
        )
    flash("Demo data added.", "success")
    return redirect(url_for("dashboard"))


def get_user_expenses(user_id: int) -> list[Expense]:
    rows = db.query_all(
        """
        SELECT id, user_id, date, category, description, amount, merchant, recurring
        FROM expenses
        WHERE user_id = ?
        ORDER BY date DESC, id DESC
        """,
        (user_id,),
    )
    return [expense_from_row(row) for row in rows]


def get_user_budgets(user_id: int) -> list[Budget]:
    rows = db.query_all(
        """
        SELECT id, user_id, category, monthly_limit
        FROM budgets
        WHERE user_id = ?
        ORDER BY category
        """,
        (user_id,),
    )
    return [
        Budget(
            id=int(row["id"]),
            user_id=int(row["user_id"]),
            category=str(row["category"]),
            monthly_limit=float(row["monthly_limit"]),
        )
        for row in rows
    ]


def create_user(name: str, email: str, password: str) -> User:
    user_id = db.insert(
        """
        INSERT INTO users (name, email, password_hash, created_at)
        VALUES (?, ?, ?, ?) RETURNING id
        """,
        (
            name,
            email,
            generate_password_hash(password),
            datetime.now().isoformat(timespec="seconds"),
        ),
    )
    return find_user_by_id(user_id)  # type: ignore[return-value]


def update_user(user_id: int, name: str, password: str | None) -> None:
    if password:
        db.execute(
            "UPDATE users SET name = ?, password_hash = ? WHERE id = ?",
            (name, generate_password_hash(password), user_id),
        )
    else:
        db.execute("UPDATE users SET name = ? WHERE id = ?", (name, user_id))


def find_user_by_email(email: str) -> User | None:
    row = db.query_one(
        "SELECT id, name, email, password_hash, created_at FROM users WHERE email = ?",
        (email,),
    )
    return user_from_row(row) if row else None


def find_user_by_id(user_id: int) -> User | None:
    row = db.query_one(
        "SELECT id, name, email, password_hash, created_at FROM users WHERE id = ?",
        (user_id,),
    )
    return user_from_row(row) if row else None


def user_from_row(row: dict[str, Any]) -> User:
    return User(
        id=int(row["id"]),
        name=str(row["name"]),
        email=str(row["email"]),
        password_hash=str(row["password_hash"]),
        created_at=str(row["created_at"]),
    )


def expense_from_row(row: dict[str, Any]) -> Expense:
    return Expense(
        id=int(row["id"]),
        user_id=int(row["user_id"]),
        date=datetime.strptime(str(row["date"]), "%Y-%m-%d").date(),
        category=str(row["category"]),
        description=str(row["description"]),
        amount=float(row["amount"]),
        merchant=str(row["merchant"]),
        recurring=bool(row["recurring"]),
    )


def record_login_attempt(email: str, ip_address: str, success: bool) -> None:
    db.insert(
        """
        INSERT INTO login_attempts (email, ip_address, attempted_at, success)
        VALUES (?, ?, ?, ?) RETURNING id
        """,
        (email or "unknown", ip_address, datetime.now().isoformat(timespec="seconds"), success),
    )


def login_is_limited(email: str, ip_address: str) -> bool:
    cutoff = (datetime.now() - timedelta(minutes=15)).isoformat(timespec="seconds")
    row = db.query_one(
        """
        SELECT COUNT(*) AS count
        FROM login_attempts
        WHERE email = ? AND ip_address = ? AND success = ? AND attempted_at >= ?
        """,
        (email or "unknown", ip_address, False, cutoff),
    )
    return int(row["count"] if row else 0) >= 5


def filter_expenses(expenses: list[Expense], filters: dict[str, str]) -> list[Expense]:
    query = filters.get("query", "").lower()
    return [
        expense
        for expense in expenses
        if matches_category(expense, filters.get("category", ""))
        and matches_month(expense, filters.get("month", ""))
        and matches_date_range(
            expense,
            filters.get("start_date", ""),
            filters.get("end_date", ""),
        )
        and matches_query(expense, query)
    ]


def category_totals(expenses: list[Expense]) -> list[tuple[str, float, float]]:
    totals: dict[str, float] = {}
    total_spend = sum(expense.amount for expense in expenses)

    for expense in expenses:
        totals[expense.category] = totals.get(expense.category, 0.0) + expense.amount

    return [
        (category, total, percent(total, total_spend))
        for category, total in sorted(totals.items(), key=lambda item: item[1], reverse=True)
    ]


def monthly_totals(expenses: list[Expense]) -> list[tuple[str, float, float]]:
    totals: dict[str, float] = {}
    for expense in expenses:
        month = expense.date.strftime("%Y-%m")
        totals[month] = totals.get(month, 0.0) + expense.amount

    recent = sorted(totals.items())[-6:]
    largest = max((total for _, total in recent), default=0)
    return [(month, total, percent(total, largest)) for month, total in recent]


def budget_status(expenses: list[Expense], budgets: list[Budget]) -> list[tuple[Budget, float, float]]:
    totals: dict[str, float] = {}
    for expense in expenses:
        totals[expense.category] = totals.get(expense.category, 0.0) + expense.amount

    return [
        (budget, totals.get(budget.category, 0.0), percent(totals.get(budget.category, 0.0), budget.monthly_limit))
        for budget in budgets
    ]


def matches_category(expense: Expense, category_filter: str) -> bool:
    return not category_filter or expense.category == category_filter


def matches_month(expense: Expense, month_filter: str) -> bool:
    if not month_filter:
        return True
    try:
        datetime.strptime(month_filter, "%Y-%m")
    except ValueError:
        return False
    return expense.date.strftime("%Y-%m") == month_filter


def matches_date_range(expense: Expense, start_date: str, end_date: str) -> bool:
    if start_date:
        try:
            if expense.date < datetime.strptime(start_date, "%Y-%m-%d").date():
                return False
        except ValueError:
            return False
    if end_date:
        try:
            if expense.date > datetime.strptime(end_date, "%Y-%m-%d").date():
                return False
        except ValueError:
            return False
    return True


def matches_query(expense: Expense, query: str) -> bool:
    if not query:
        return True
    haystack = " ".join([expense.description, expense.merchant, expense.category]).lower()
    return query in haystack


def clean_required(value: str, label: str) -> str | None:
    cleaned = value.strip()
    if cleaned:
        return cleaned
    flash(f"{label} is required.", "error")
    return None


def parse_date(value: str) -> date | None:
    if not value.strip():
        return date.today()
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError:
        flash("Enter a valid date.", "error")
        return None


def parse_amount(value: str) -> float | None:
    try:
        amount = float(value)
    except ValueError:
        flash("Enter a valid amount.", "error")
        return None
    if amount <= 0:
        flash("Amount must be greater than zero.", "error")
        return None
    return amount


def average(values: list[float]) -> float:
    if not values:
        return 0
    return sum(values) / len(values)


def percent(value: float, total: float) -> float:
    if total <= 0:
        return 0
    return min((value / total) * 100, 100)


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
