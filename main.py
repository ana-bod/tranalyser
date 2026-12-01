from flask import Flask, render_template, request, redirect, url_for, flash, session
import pandas as pd
import sqlite3
import os
import re
from datetime import datetime
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("MY_SECRET_KEY")

temp_data = None


# --- ДОПОМІЖНІ ФУНКЦІЇ ---
def check_password_strength(password):
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one number."
    return True, ""


def log_action(username, action):
    conn = sqlite3.connect('investigations.db')
    cursor = conn.cursor()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("INSERT INTO audit_logs (username, action, timestamp) VALUES (?, ?, ?)", (username, action, now))
    conn.commit()
    conn.close()


# --- ІНІЦІАЛІЗАЦІЯ БАЗИ ДАНИХ ---
def init_db():
    conn = sqlite3.connect('investigations.db')
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            full_name TEXT,
            email TEXT,
            status TEXT NOT NULL
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS sus_table (
            hash TEXT PRIMARY KEY,
            time TEXT,
            input_count INTEGER,
            output_count INTEGER,
            input_total_usd REAL,
            output_total_usd REAL,
            fee_usd REAL,
            fee_percent REAL,
            scan_type TEXT
        )
    ''')

    # Нова таблиця для журналу логів
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            action TEXT,
            timestamp TEXT
        )
    ''')

    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        hashed_pw = generate_password_hash("Admin123!")  # Пароль адміна тепер відповідає вимогам
        cursor.execute(
            "INSERT INTO users (username, password_hash, role, full_name, email, status) VALUES (?, ?, ?, ?, ?, ?)",
            ("admin", hashed_pw, "admin", "System Administrator", "admin@system.local", "approved"))
        log_action("SYSTEM", "Created default admin account")

    conn.commit()
    conn.close()


with app.app_context():
    init_db()


# --- АВТОРИЗАЦІЯ ТА РЕЄСТРАЦІЯ ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect('investigations.db')
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, password_hash, role, status FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        conn.close()

        if user and check_password_hash(user[2], password):
            if user[4] != 'approved':
                log_action(username, "Failed login attempt (Account pending approval)")
                flash("Your account is pending admin approval.")
                return redirect(url_for('login'))

            session['user_id'] = user[0]
            session['username'] = user[1]
            session['role'] = user[3]
            log_action(username, "Logged in successfully")
            flash("Authentication successful.")
            return redirect(url_for('home'))
        else:
            log_action(username, "Failed login attempt (Invalid credentials)")
            flash("Access Denied: Invalid credentials.")

    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        full_name = request.form['full_name']
        email = request.form['email']

        # Перевірка надійності пароля
        is_valid, msg = check_password_strength(password)
        if not is_valid:
            flash(f"Security Requirement: {msg}")
            return redirect(url_for('register'))

        conn = sqlite3.connect('investigations.db')
        cursor = conn.cursor()
        try:
            hashed_pw = generate_password_hash(password)
            cursor.execute(
                "INSERT INTO users (username, password_hash, role, full_name, email, status) VALUES (?, ?, ?, ?, ?, ?)",
                (username, hashed_pw, "user", full_name, email, "pending"))
            conn.commit()
            log_action(username, "Registered a new account (Pending)")
            flash("Registration successful! Please wait for an Administrator to approve your account.")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash("Username already taken.")
        finally:
            conn.close()

    return render_template('register.html')


@app.route('/logout')
def logout():
    if 'username' in session:
        log_action(session['username'], "Logged out")
    session.clear()
    flash("You have been securely logged out.")
    return redirect(url_for('home'))


# --- ОСНОВНІ МАРШРУТИ ---
@app.route('/', methods=['GET', 'POST'])
def home():
    global temp_data

    if request.method == 'POST':
        uploaded_file = request.files['dataset']
        scan_type = request.form.get('scan_type')

        if uploaded_file:
            df = pd.read_csv(uploaded_file, sep='\t')
            df['fee_percent'] = df['fee_usd'] / df['input_total_usd']

            if scan_type == 'micro':
                sus_transactions = df[
                    (df['input_total_usd'] > 1000) & (df['input_total_usd'] < 20000) &
                    (df['input_count'] <= 2) & (df['output_count'] <= 2) & (df['fee_usd'] > 50)
                    ].copy()
            elif scan_type == 'whale':
                sus_transactions = df[
                    (df['input_total_usd'] > 100000) & (df['output_count'] <= 5) & (df['fee_usd'] > 100)
                    ].copy()
            else:
                sus_transactions = pd.DataFrame()

            if not sus_transactions.empty:
                sus_transactions['scan_type'] = scan_type

            temp_data = sus_transactions
            html_table = sus_transactions.to_html(index=False, float_format=lambda x: f"{x:,.2f}", classes='data-table')

            if 'username' in session:
                log_action(session['username'], f"Scanned dataset using '{scan_type}' model")

            return render_template('index.html', table=html_table, count=len(sus_transactions))

    return render_template('index.html', table=None, count=0)


@app.route('/save', methods=['POST'])
def save_to_db():
    if 'user_id' not in session: return redirect(url_for('login'))
    global temp_data

    if temp_data is not None and not temp_data.empty:
        conn = sqlite3.connect('investigations.db')
        columns = ['hash', 'time', 'input_count', 'output_count', 'input_total_usd', 'output_total_usd', 'fee_usd',
                   'fee_percent', 'scan_type']
        data_to_save = temp_data[columns]
        try:
            old_hashes = pd.read_sql("SELECT hash FROM sus_table", conn)['hash'].tolist()
            new_data = data_to_save[~data_to_save['hash'].isin(old_hashes)]
        except Exception:
            new_data = data_to_save

        if not new_data.empty:
            new_data.to_sql('sus_table', conn, if_exists='append', index=False)
            log_action(session['username'], f"Saved {len(new_data)} new anomaly records to database")
            flash(f"Secured {len(new_data)} new records.")
        else:
            flash("All anomalies are already logged.")
        conn.close()
    else:
        flash("No data available to save.")
    return redirect(url_for('home'))


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session: return redirect(url_for('login'))
    conn = sqlite3.connect('investigations.db')
    df = pd.read_sql("SELECT * FROM sus_table", conn)
    records = df.to_dict(orient='records')
    conn.close()
    return render_template('dashboard.html', records=records)


@app.route('/delete/<tx_hash>', methods=['POST'])
def delete_record(tx_hash):
    if session.get('role') != 'admin':
        flash("Unauthorized action.")
        return redirect(url_for('dashboard'))

    conn = sqlite3.connect('investigations.db')
    cursor = conn.cursor()
    cursor.execute("DELETE FROM sus_table WHERE hash = ?", (tx_hash,))
    conn.commit()
    conn.close()

    log_action(session['username'], f"Deleted record with hash: {tx_hash}")
    flash("Record deleted successfully.")
    return redirect(url_for('dashboard'))


# --- ПРОФІЛЬ ТА БЕЗПЕКА ---
@app.route('/profile', methods=['GET', 'POST'])
def profile():
    if 'user_id' not in session: return redirect(url_for('login'))

    conn = sqlite3.connect('investigations.db')
    cursor = conn.cursor()

    if request.method == 'POST':
        new_username = request.form['username']
        new_full_name = request.form['full_name']
        new_email = request.form['email']

        try:
            cursor.execute("UPDATE users SET username=?, full_name=?, email=? WHERE id=?",
                           (new_username, new_full_name, new_email, session['user_id']))
            conn.commit()
            if new_username != session['username']:
                log_action(session['username'], f"Changed username to {new_username}")
                session['username'] = new_username
            flash("Profile details updated successfully.")
        except sqlite3.IntegrityError:
            flash("Username already taken.")

    cursor.execute("SELECT username, full_name, email FROM users WHERE id=?", (session['user_id'],))
    user_info = cursor.fetchone()
    conn.close()

    return render_template('profile.html', user=user_info)


@app.route('/change_password', methods=['GET', 'POST'])
def change_password():
    if 'user_id' not in session: return redirect(url_for('login'))

    if request.method == 'POST':
        current_password = request.form['current_password']
        new_password = request.form['new_password']
        confirm_password = request.form['confirm_password']

        conn = sqlite3.connect('investigations.db')
        cursor = conn.cursor()
        cursor.execute("SELECT password_hash FROM users WHERE id = ?", (session['user_id'],))
        user = cursor.fetchone()

        # 1. Перевірка старого пароля
        if not check_password_hash(user[0], current_password):
            flash("Incorrect current password.")
            return redirect(url_for('change_password'))

        # 2. Перевірка співпадіння нового
        if new_password != confirm_password:
            flash("New passwords do not match.")
            return redirect(url_for('change_password'))

        # 3. Перевірка надійності
        is_valid, msg = check_password_strength(new_password)
        if not is_valid:
            flash(f"Security Requirement: {msg}")
            return redirect(url_for('change_password'))

        # Збереження нового пароля
        hashed_pw = generate_password_hash(new_password)
        cursor.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hashed_pw, session['user_id']))
        conn.commit()
        conn.close()

        log_action(session['username'], "Changed password successfully")
        flash("Password updated successfully.")
        return redirect(url_for('profile'))

    return render_template('change_password.html')


# --- ПАНЕЛЬ АДМІНІСТРАТОРА ТА ЛОГИ ---
@app.route('/admin', methods=['GET'])
def admin_panel():
    if session.get('role') != 'admin': return redirect(url_for('home'))

    conn = sqlite3.connect('investigations.db')
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, full_name, email, role, status FROM users")
    all_users = cursor.fetchall()
    conn.close()

    return render_template('admin.html', users=all_users)


@app.route('/admin/approve/<int:user_id>', methods=['POST'])
def approve_user(user_id):
    if session.get('role') == 'admin':
        conn = sqlite3.connect('investigations.db')
        conn.execute("UPDATE users SET status='approved' WHERE id=?", (user_id,))
        conn.commit()
        conn.close()
        log_action(session['username'], f"Approved user ID {user_id}")
        flash("User approved.")
    return redirect(url_for('admin_panel'))


@app.route('/admin/delete_user/<int:user_id>', methods=['POST'])
def delete_user(user_id):
    if session.get('role') == 'admin':
        if user_id == session['user_id']:
            flash("You cannot delete yourself.")
        else:
            conn = sqlite3.connect('investigations.db')
            conn.execute("DELETE FROM users WHERE id=?", (user_id,))
            conn.commit()
            conn.close()
            log_action(session['username'], f"Deleted user ID {user_id}")
            flash("User deleted.")
    return redirect(url_for('admin_panel'))


@app.route('/admin/logs')
def view_logs():
    if session.get('role') != 'admin': return redirect(url_for('home'))

    conn = sqlite3.connect('investigations.db')
    df = pd.read_sql("SELECT * FROM audit_logs ORDER BY id DESC", conn)
    logs = df.to_dict(orient='records')
    conn.close()

    return render_template('logs.html', logs=logs)


if __name__ == '__main__':
    app.run(debug=True)