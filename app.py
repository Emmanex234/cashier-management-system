from flask import Flask, request, jsonify, render_template, session, redirect, url_for
from flask_cors import CORS
import sqlite3
import hashlib
import datetime
import secrets
import os
from functools import wraps

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)
CORS(app)

# Database initialization
def init_db():
    conn = sqlite3.connect('cashier_system.db')
    cursor = conn.cursor()
    
    # Create admins table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create cashiers table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS cashiers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cashier_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            mobile TEXT NOT NULL,
            address TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_active BOOLEAN DEFAULT TRUE
        )
    ''')
    
    # Create login_logs table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cashier_id TEXT NOT NULL,
            cashier_name TEXT NOT NULL,
            login_time TIMESTAMP NOT NULL,
            logout_time TIMESTAMP,
            session_duration INTEGER,
            ip_address TEXT,
            user_agent TEXT,
            FOREIGN KEY (cashier_id) REFERENCES cashiers (cashier_id)
        )
    ''')
    
    # Insert default admin if not exists
    cursor.execute('SELECT COUNT(*) FROM admins WHERE username = ?', ('admin',))
    if cursor.fetchone()[0] == 0:
        admin_password = hash_password('admin123')
        cursor.execute('INSERT INTO admins (username, password_hash) VALUES (?, ?)', 
                      ('admin', admin_password))
    
    conn.commit()
    conn.close()

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def generate_cashier_id():
    conn = sqlite3.connect('cashier_system.db')
    cursor = conn.cursor()
    cursor.execute('SELECT COUNT(*) FROM cashiers')
    count = cursor.fetchone()[0] + 1
    conn.close()
    return f"CSH{count:04d}"

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get('user_type') != 'admin':
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

def cashier_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get('user_type') != 'cashier':
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

# Routes
@app.route('/')
def index():
    if 'user_id' in session:
        if session.get('user_type') == 'admin':
            return redirect(url_for('admin_page'))
        else:
            return redirect(url_for('cashier_page'))
    return render_template('index.html')

@app.route('/admin')
@login_required
@admin_required
def admin_page():
    return render_template('admin.html')

@app.route('/cashier')
@login_required
@cashier_required
def cashier_page():
    return render_template('cashier.html')

@app.route('/admin/login', methods=['POST'])
def admin_login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    conn = sqlite3.connect('cashier_system.db')
    cursor = conn.cursor()
    cursor.execute('SELECT id, password_hash FROM admins WHERE username = ?', (username,))
    admin = cursor.fetchone()
    conn.close()
    
    if admin and admin[1] == hash_password(password):
        session['user_id'] = admin[0]
        session['user_type'] = 'admin'
        session['username'] = username
        return jsonify({'success': True, 'message': 'Login successful'})
    
    return jsonify({'error': 'Invalid credentials'}), 401

@app.route('/cashier/login', methods=['POST'])
def cashier_login():
    data = request.get_json()
    cashier_id = data.get('cashier_id')
    password = data.get('password')
    
    if not cashier_id or not password:
        return jsonify({'error': 'Cashier ID and password required'}), 400
    
    conn = sqlite3.connect('cashier_system.db')
    cursor = conn.cursor()
    cursor.execute('SELECT id, name, password_hash, is_active FROM cashiers WHERE cashier_id = ?', (cashier_id,))
    cashier = cursor.fetchone()
    
    if cashier and cashier[3] and cashier[2] == hash_password(password):
        # Log the login
        cursor.execute('''
            INSERT INTO login_logs (cashier_id, cashier_name, login_time, ip_address, user_agent)
            VALUES (?, ?, ?, ?, ?)
        ''', (cashier_id, cashier[1], datetime.datetime.now().isoformat(), 
              request.remote_addr, request.headers.get('User-Agent')))
        
        log_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        session['user_id'] = cashier[0]
        session['user_type'] = 'cashier'
        session['cashier_id'] = cashier_id
        session['cashier_name'] = cashier[1]
        session['login_log_id'] = log_id
        
        return jsonify({
            'success': True, 
            'message': 'Login successful',
            'cashier_name': cashier[1]
        })
    
    conn.close()
    return jsonify({'error': 'Invalid credentials or inactive account'}), 401

@app.route('/logout', methods=['POST'])
def logout():
    if session.get('user_type') == 'cashier' and session.get('login_log_id'):
        # Update logout time
        conn = sqlite3.connect('cashier_system.db')
        cursor = conn.cursor()
        logout_time = datetime.datetime.now().isoformat()
        
        cursor.execute('SELECT login_time FROM login_logs WHERE id = ?', (session['login_log_id'],))
        login_time = cursor.fetchone()
        
        if login_time:
            login_dt = datetime.datetime.fromisoformat(login_time[0])
            logout_dt = datetime.datetime.fromisoformat(logout_time)
            duration = int((logout_dt - login_dt).total_seconds())
            
            cursor.execute('''
                UPDATE login_logs 
                SET logout_time = ?, session_duration = ?
                WHERE id = ?
            ''', (logout_time, duration, session['login_log_id']))
        
        conn.commit()
        conn.close()
    
    session.clear()
    return jsonify({'success': True, 'message': 'Logged out successfully'})

@app.route('/admin/cashiers', methods=['GET'])
@login_required
@admin_required
def get_cashiers():
    conn = sqlite3.connect('cashier_system.db')
    cursor = conn.cursor()
    cursor.execute('''
        SELECT cashier_id, name, mobile, address, email, created_at, is_active
        FROM cashiers ORDER BY created_at DESC
    ''')
    cashiers = cursor.fetchall()
    conn.close()
    
    cashiers_list = []
    for cashier in cashiers:
        cashiers_list.append({
            'cashier_id': cashier[0],
            'name': cashier[1],
            'mobile': cashier[2],
            'address': cashier[3],
            'email': cashier[4],
            'created_at': cashier[5],
            'is_active': bool(cashier[6])
        })
    
    return jsonify(cashiers_list)

@app.route('/admin/cashiers', methods=['POST'])
@login_required
@admin_required
def add_cashier():
    data = request.get_json()
    name = data.get('name')
    mobile = data.get('mobile')
    address = data.get('address')
    email = data.get('email')
    password = data.get('password')
    
    if not all([name, mobile, address, email, password]):
        return jsonify({'error': 'All fields are required'}), 400
    
    cashier_id = generate_cashier_id()
    password_hash = hash_password(password)
    
    conn = sqlite3.connect('cashier_system.db')
    cursor = conn.cursor()
    
    try:
        cursor.execute('''
            INSERT INTO cashiers (cashier_id, name, mobile, address, email, password_hash)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (cashier_id, name, mobile, address, email, password_hash))
        conn.commit()
        conn.close()
        
        return jsonify({
            'success': True,
            'message': 'Cashier added successfully',
            'cashier_id': cashier_id
        })
    except sqlite3.IntegrityError as e:
        conn.close()
        if 'email' in str(e):
            return jsonify({'error': 'Email already exists'}), 400
        return jsonify({'error': 'Database error'}), 500

@app.route('/admin/login-logs', methods=['GET'])
@login_required
@admin_required
def get_login_logs():
    conn = sqlite3.connect('cashier_system.db')
    cursor = conn.cursor()
    cursor.execute('''
        SELECT cashier_id, cashier_name, login_time, logout_time, 
               session_duration, ip_address
        FROM login_logs 
        ORDER BY login_time DESC
        LIMIT 100
    ''')
    logs = cursor.fetchall()
    conn.close()
    
    logs_list = []
    for log in logs:
        duration_str = "Active"
        if log[4]:  # session_duration
            hours = log[4] // 3600
            minutes = (log[4] % 3600) // 60
            duration_str = f"{hours}h {minutes}m"
        
        logs_list.append({
            'cashier_id': log[0],
            'cashier_name': log[1],
            'login_time': log[2],
            'logout_time': log[3] or 'Still logged in',
            'duration': duration_str,
            'ip_address': log[5]
        })
    
    return jsonify(logs_list)

@app.route('/cashier/profile', methods=['GET'])
@login_required
@cashier_required
def get_cashier_profile():
    conn = sqlite3.connect('cashier_system.db')
    cursor = conn.cursor()
    cursor.execute('''
        SELECT cashier_id, name, mobile, address, email, created_at
        FROM cashiers WHERE cashier_id = ?
    ''', (session['cashier_id'],))
    cashier = cursor.fetchone()
    conn.close()
    
    if cashier:
        return jsonify({
            'cashier_id': cashier[0],
            'name': cashier[1],
            'mobile': cashier[2],
            'address': cashier[3],
            'email': cashier[4],
            'created_at': cashier[5]
        })
    
    return jsonify({'error': 'Cashier not found'}), 404

if __name__ == '__main__':
    init_db()
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=True)