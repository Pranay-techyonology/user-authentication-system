# User Authentication System

A standalone Flask application demonstrating a secure, session-based user
authentication flow — a common building block for larger web apps.

## Features

- User registration with password confirmation
- Password strength validation (min length, letters + digits)
- Secure password hashing with Werkzeug (`generate_password_hash` / `check_password_hash`)
- Login with username **or** email
- "Remember me" persistent sessions
- Account lockout after repeated failed login attempts (brute-force protection)
- Change password (requires current password)
- Logout / session clearing
- Flash messages for clear user feedback

## Tech Stack

- Python 3.10+
- Flask
- Flask-SQLAlchemy (SQLite database)
- Jinja2 templates + inline CSS (dark theme)

## Project Structure

```
user-authentication-system/
├── app.py                    # Flask app: models, routes, auth logic
├── requirements.txt
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── register.html
│   ├── login.html
│   ├── dashboard.html
│   └── change_password.html
└── .gitignore
```

## Setup & Run

```bash
# 1. Clone and enter the project
git clone https://github.com/<your-username>/user-authentication-system.git
cd user-authentication-system

# 2. Create a virtual environment
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Initialize the database
flask --app app.py init-db

# 5. Run the app
python app.py
```

Visit **http://127.0.0.1:5000** in your browser.

## Security Notes

- Passwords are never stored in plain text — only salted hashes.
- Accounts lock for 15 minutes after 5 consecutive failed login attempts.
- Change the `SECRET_KEY` in `app.py` before deploying anywhere real.

## Possible Extensions

- Email verification on signup
- Password reset via email token
- JWT-based auth for a REST API / SPA frontend
- Two-factor authentication (TOTP)

## License

MIT
