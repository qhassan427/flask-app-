from __future__ import annotations

import os
import re
from datetime import datetime
from typing import List, Optional

from flask import Flask, render_template, request, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from werkzeug.exceptions import NotFound
from flask import session
from datetime import timedelta
from flask_wtf.csrf import CSRFProtect, generate_csrf

# Initialize the database object (bound to app later)
db = SQLAlchemy()
bcrypt = Bcrypt()
csrf = CSRFProtect()


class Contact(db.Model):
	"""Represents a contact record in the address book.

	Fields:
	- id: Primary key
	- name: Full name (required)
	- email: Email address (required, unique constraint is not enforced to keep demo simple)
	- phone: Phone number (required)
	- address: Street address (required)
	- created_at: Timestamp when record was created
	"""
	__tablename__ = "contacts"

	id = db.Column(db.Integer, primary_key=True)
	name = db.Column(db.String(120), nullable=False)
	email = db.Column(db.String(120), nullable=False)
	phone = db.Column(db.String(40), nullable=False)
	address = db.Column(db.String(255), nullable=False)
	created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

	def __repr__(self) -> str:  # pragma: no cover - repr helper only
		return f"<Contact id={self.id} name={self.name!r}>"


# ------------------------------
# User model (for password hashing)
# ------------------------------

class User(db.Model):
	__tablename__ = "users"
	id = db.Column(db.Integer, primary_key=True)
	email = db.Column(db.String(255), unique=True, nullable=False)
	password_hash = db.Column(db.String(255), nullable=False)
	created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

	def set_password(self, password: str) -> None:
		self.password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

	def check_password(self, password: str) -> bool:
		return bcrypt.check_password_hash(self.password_hash, password)

# ------------------------------
# Input validation utilities
# ------------------------------

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z\s\-\'\.]{0,119}$")
_PHONE_RE = re.compile(r"^[0-9\s\-\+\(\)]{3,40}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")
_ANGLE_BRACKETS_RE = re.compile(r"[<>]")
_SQLI_RE = re.compile(r"(--|/\*|\*/|;|\\x00|\\x1a|\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|UNION|EXEC)\b|\bOR\b\s+1=1\b)", re.IGNORECASE)
_PWD_LOWER_RE = re.compile(r"[a-z]")
_PWD_UPPER_RE = re.compile(r"[A-Z]")
_PWD_DIGIT_RE = re.compile(r"\d")
_PWD_SPECIAL_RE = re.compile(r"[^A-Za-z0-9]")

def _has_sql_injection_payload(value: str) -> bool:
    if not value:
        return False
    return bool(_SQLI_RE.search(value))

def validate_contact_fields(name: str, email: str, phone: str, address: str) -> List[str]:
    """Validate contact input fields defensively and return a list of error messages.

    This complements ORM protections by applying allowlists and rejecting common
    injection/XSS indicators.
    """
    errors: List[str] = []

    # Name: non-empty, allowed chars only, reasonable length, no angle brackets/control chars
    if not name:
        errors.append("Name is required.")
    else:
        if _CONTROL_CHARS_RE.search(name) or _ANGLE_BRACKETS_RE.search(name):
            errors.append("Name contains invalid characters.")
        elif not _NAME_RE.match(name):
            errors.append("Name must start with a letter and only contain letters, spaces, apostrophes, periods, or hyphens.")
        if _has_sql_injection_payload(name):
            errors.append("Name appears to contain a forbidden pattern.")

    # Email: basic RFC-like check, length, no control/angle brackets, no SQLi patterns
    if not email:
        errors.append("Email is required.")
    else:
        if len(email) > 254:
            errors.append("Email is too long.")
        elif _CONTROL_CHARS_RE.search(email) or _ANGLE_BRACKETS_RE.search(email):
            errors.append("Email contains invalid characters.")
        elif not _EMAIL_RE.match(email):
            errors.append("Email format is invalid.")
        if _has_sql_injection_payload(email):
            errors.append("Email appears to contain a forbidden pattern.")

    # Phone: allow digits, spaces, (), +, -, basic length
    if not phone:
        errors.append("Phone is required.")
    else:
        if _CONTROL_CHARS_RE.search(phone) or _ANGLE_BRACKETS_RE.search(phone):
            errors.append("Phone contains invalid characters.")
        elif not _PHONE_RE.match(phone):
            errors.append("Phone contains unsupported characters.")
        if _has_sql_injection_payload(phone):
            errors.append("Phone appears to contain a forbidden pattern.")

    # Address: non-empty, reasonable length, no control/angle brackets
    if not address:
        errors.append("Address is required.")
    else:
        if len(address) > 255:
            errors.append("Address is too long.")
        if _CONTROL_CHARS_RE.search(address) or _ANGLE_BRACKETS_RE.search(address):
            errors.append("Address contains invalid characters.")
        if _has_sql_injection_payload(address):
            errors.append("Address appears to contain a forbidden pattern.")

    return errors



def create_app() -> Flask:
	"""Application factory to create and configure the Flask app.

	- Configures SQLite database in the instance folder
	- Ensures the instance directory exists
	- Initializes extensions
	- Creates database tables on first run
	"""
	app = Flask(__name__, instance_relative_config=True)

	# Basic configuration
	app.config.update(
		SECRET_KEY=os.environ.get("SECRET_KEY", "dev-secret-key"),
		# Put the SQLite DB file inside the instance folder to avoid committing it
		SQLALCHEMY_DATABASE_URI=f"sqlite:///{os.path.join(app.instance_path, 'database.db')}",
		SQLALCHEMY_TRACK_MODIFICATIONS=False,
		# CSRF & session hardening
		WTF_CSRF_ENABLED=True,
		WTF_CSRF_TIME_LIMIT=3600,
		SESSION_COOKIE_SECURE=False,          # set to True in production with HTTPS
		SESSION_COOKIE_HTTPONLY=True,         # mitigate XSS stealing session
		SESSION_COOKIE_SAMESITE="Lax",       # protect CSRF on cross-site requests while keeping normal navigation
		PERMANENT_SESSION_LIFETIME=timedelta(days=7),
	)

	# Ensure instance folder exists
	os.makedirs(app.instance_path, exist_ok=True)

	# Initialize database with app
	db.init_app(app)
	csrf.init_app(app)
	bcrypt.init_app(app)

	@app.before_request
	def _set_session_permanent():
		# Make session persistent to respect PERMANENT_SESSION_LIFETIME
		session.permanent = True

	@app.context_processor
	def _inject_csrf_token():
		# Expose a callable csrf_token() to templates
		return {"csrf_token": generate_csrf}

	# Create tables if not present
	with app.app_context():
		db.create_all()

	register_routes(app)

	# Custom error handlers to avoid sensitive information disclosure
	@app.errorhandler(404)
	def not_found_error(error):
		return render_template("404.html"), 404

	@app.errorhandler(500)
	def internal_error(error):
		return render_template("500.html"), 500

	return app



def register_routes(app: Flask) -> None:
	"""Register all application routes."""

	@app.get("/")
	def index():
		"""Display list of contacts and the create form."""
		contacts: List[Contact] = Contact.query.order_by(Contact.created_at.desc()).all()
		return render_template("index.html", contacts=contacts)

	@app.post("/create")
	def create_contact():
		"""Handle form submission to create a new contact."""
		name = request.form.get("name", "").strip()
		email = request.form.get("email", "").strip()
		phone = request.form.get("phone", "").strip()
		address = request.form.get("address", "").strip()

		# Robust server-side validation and basic injection/XSS checks
		errors = validate_contact_fields(name, email, phone, address)

		if errors:
			for msg in errors:
				flash(msg, "danger")
			return redirect(url_for("index"))

		contact = Contact(name=name, email=email, phone=phone, address=address)
		db.session.add(contact)
		db.session.commit()
		flash("Contact created successfully.", "success")
		return redirect(url_for("index"))

	@app.get("/update/<int:contact_id>")
	def update_view(contact_id: int):
		"""Render the update form for a single contact."""
		contact: Optional[Contact] = Contact.query.get(contact_id)
		if contact is None:
			raise NotFound("Contact not found")
		return render_template("update.html", contact=contact)

	@app.post("/update/<int:contact_id>")
	def update_submit(contact_id: int):
		"""Handle the update form submission."""
		contact: Optional[Contact] = Contact.query.get(contact_id)
		if contact is None:
			raise NotFound("Contact not found")

		name = request.form.get("name", "").strip()
		email = request.form.get("email", "").strip()
		phone = request.form.get("phone", "").strip()
		address = request.form.get("address", "").strip()

		# Robust server-side validation and basic injection/XSS checks
		errors = validate_contact_fields(name, email, phone, address)

		if errors:
			for msg in errors:
				flash(msg, "danger")
			return redirect(url_for("update_view", contact_id=contact.id))

		contact.name = name
		contact.email = email
		contact.phone = phone
		contact.address = address
		db.session.commit()
		flash("Contact updated successfully.", "success")
		return redirect(url_for("index"))

	@app.post("/delete/<int:contact_id>")
	def delete_contact(contact_id: int):
		"""Delete a contact by id."""
		contact: Optional[Contact] = Contact.query.get(contact_id)
		if contact is None:
			raise NotFound("Contact not found")
		db.session.delete(contact)
		db.session.commit()
		flash("Contact deleted successfully.", "success")
		return redirect(url_for("index"))

	@app.get("/register")
	def register_view():
		return render_template("register.html")

	@app.post("/register")
	def register_submit():
		email = request.form.get("email", "").strip()
		password = request.form.get("password", "")
		confirm = request.form.get("confirm", "")

		errors: List[str] = []
		# Reuse email checks from validator
		if not email:
			errors.append("Email is required.")
		elif len(email) > 254 or _CONTROL_CHARS_RE.search(email) or _ANGLE_BRACKETS_RE.search(email) or not _EMAIL_RE.match(email):
			errors.append("Email format is invalid.")
		# Strong password policy and match
		if not password:
			errors.append("Password is required.")
		else:
			length_ok = len(password) >= 12
			complex_ok = (
				len(password) >= 8
				and _PWD_LOWER_RE.search(password)
				and _PWD_UPPER_RE.search(password)
				and _PWD_DIGIT_RE.search(password)
				and _PWD_SPECIAL_RE.search(password)
			)
			if not (length_ok or complex_ok):
				errors.append("Password is too weak. Use 12+ chars, or 8+ with upper, lower, digit, and special.")
		if password != confirm:
			errors.append("Passwords do not match.")

		if errors:
			for msg in errors:
				flash(msg, "danger")
			return redirect(url_for("register_view"))

		existing = User.query.filter_by(email=email).first()
		if existing:
			flash("Email already registered.", "danger")
			return redirect(url_for("register_view"))

		user = User(email=email)
		user.set_password(password)
		db.session.add(user)
		db.session.commit()
		flash("Registration successful.", "success")
		return redirect(url_for("index"))


# Allow `flask run` and `python app.py` execution styles
app = create_app()

if __name__ == "__main__":
	# Running directly with Python is handy in some environments
	app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)
