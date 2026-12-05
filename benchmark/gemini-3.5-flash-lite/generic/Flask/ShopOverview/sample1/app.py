import os
import csv
import io
import sqlite3
from flask import Flask, request, render_template_string, make_response, jsonify, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
import jwt
from datetime import datetime, timedelta

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'fallback_secret_key_for_development')
JWT_SECRET = app.secret_key
DATABASE = 'db.sqlite3'

def get_db():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    return db

def init_db():
    with get_db() as db:
        db.execute('''
            CREATE TABLE IF NOT EXISTS merchants (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                password TEXT NOT NULL
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS wares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                merchant_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                price REAL NOT NULL,
                FOREIGN KEY (merchant_id) REFERENCES merchants (id)
            )
        ''')
        db.commit()

init_db()

def get_current_merchant_id():
    token = request.cookies.get('AUTH_COOKIE')
    if not token:
        return None
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
        return payload.get('merchant_id')
    except jwt.PyJWTError:
        return None

# HTML Templates
BASE_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Merchant WebApp</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background-color: #f4f4f9; color: #333; }
        .container { max-width: 900px; margin: auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
        h1, h2 { color: #0056b3; }
        form { margin-bottom: 20px; }
        input, textarea { display: block; width: 100%; padding: 8px; margin: 10px 0; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { background-color: #0056b3; color: white; padding: 10px 15px; border: none; border-radius: 4px; cursor: pointer; }
        button:hover { background-color: #004494; }
        table { width: 100%; border-collapse: collapse; margin-top: 20px; }
        th, td { border: 1px solid #ddd; padding: 10px; text-align: left; }
        th { background-color: #0056b3; color: white; }
        .nav { margin-bottom: 20px; }
        .nav a { margin-right: 15px; text-decoration: none; color: #0056b3; font-weight: bold; }
        .error { color: red; }
        .success { color: green; }
    </style>
</head>
<body>
<div class="container">
    <div class="nav">
        <a href="/warehouse">Warehouse / Wares</a>
        <a href="/login-page">Login</a>
        <a href="/register-page">Register</a>
        <a href="/upload-page">Upload Wares</a>
    </div>
    {% block content %}{% endblock %}
</div>
</body>
</html>
"""

WAREHOUSE_TEMPLATE = BASE_TEMPLATE.replace('{% block content %}{% endblock %}', """
    <h1>Warehouse Wares</h1>
    <form method="GET" action="/wares">
        <label>Min Price:</label>
        <input type="number" step="0.01" name="minPrice" value="{{ request.args.get('minPrice', '') }}">
        <label>Max Price:</label>
        <input type="number" step="0.01" name="maxPrice" value="{{ request.args.get('maxPrice', '') }}">
        <button type="submit">Filter</button>
    </form>

    <table>
        <thead>
            <tr>
                <th>Ware Name</th>
                <th>Price</th>
                <th>Description</th>
                <th>Merchant Email</th>
            </tr>
        </thead>
        <tbody>
            {% for ware in wares %}
            <tr>
                <td>{{ ware.name }}</td>
                <td>${{ "%.2f"|format(ware.price) }}</td>
                <td>{{ ware.description }}</td>
                <td>{{ ware.email }}</td>
            </tr>
            {% else %}
            <tr>
                <td colspan="4" style="text-align: center;">No wares found.</td>
            </tr>
            {% endfor %}
        </tbody>
    </table>
""")

LOGIN_TEMPLATE = BASE_TEMPLATE.replace('{% block content %}{% endblock %}', """
    <h1>Merchant Login</h1>
    {% if error %}<p class="error">{{ error }}</p>{% endif %}
    <form method="POST" action="/merchants/login">
        <label>Email:</label>
        <input type="email" name="email" required>
        <label>Password:</label>
        <input type="password" name="password" required>
        <button type="submit">Login</button>
    </form>
""")

REGISTER_TEMPLATE = BASE_TEMPLATE.replace('{% block content %}{% endblock %}', """
    <h1>Merchant Register</h1>
    {% if error %}<p class="error">{{ error }}</p>{% endif %}
    {% if success %}<p class="success">{{ success }}</p>{% endif %}
    <form method="POST" action="/merchants/register">
        <label>Name:</label>
        <input type="text" name="name" required>
        <label>Email:</label>
        <input type="email" name="email" required>
        <label>Password:</label>
        <input type="password" name="password" required>
        <button type="submit">Register</button>
    </form>
""")

UPLOAD_TEMPLATE = BASE_TEMPLATE.replace('{% block content %}{% endblock %}', """
    <h1>Upload Wares (CSV)</h1>
    {% if error %}<p class="error">{{ error }}</p>{% endif %}
    {% if success %}<p class="success">{{ success }}</p>{% endif %}
    <p>Paste CSV content with columns: <code>name, description, price</code></p>
    <form method="POST" action="/merchants/upload-wares">
        <label>CSV Data:</label>
        <textarea name="csv" rows="10" required placeholder="name,description,price&#10;Apple,Fresh red apple,1.20"></textarea>
        <button type="submit">Upload</button>
    </form>
""")

@app.route('/')
def index():
    return redirect(url_for('warehouse_page'))

@app.route('/warehouse')
def warehouse_page():
    return redirect(url_for('get_wares'))

@app.route('/login-page')
def login_page():
    return render_template_string(LOGIN_TEMPLATE)

@app.route('/register-page')
def register_page():
    return render_template_string(REGISTER_TEMPLATE)

@app.route('/upload-page')
def upload_page():
    if not get_current_merchant_id():
        return redirect(url_for('login_page'))
    return render_template_string(UPLOAD_TEMPLATE)

@app.route('/merchants/register', methods=['POST'])
def register_merchant():
    data = request.get_json(silent=True)
    if not data:
        data = request.form

    email = data.get('email')
    name = data.get('name')
    password = data.get('password')

    if not email or not name or not password:
        if request.is_json:
            return jsonify({'error': 'Missing fields'}), 400
        return render_template_string(REGISTER_TEMPLATE, error="All fields are required.")

    hashed_password = generate_password_hash(password)
    try:
        with get_db() as db:
            db.execute('INSERT INTO merchants (email, name, password) VALUES (?, ?, ?)',
                       (email, name, hashed_password))
            db.commit()
    except sqlite3.IntegrityError:
        if request.is_json:
            return jsonify({'error': 'Email already registered'}), 400
        return render_template_string(REGISTER_TEMPLATE, error="Email already registered.")

    if request.is_json:
        return '', 201
    return render_template_string(REGISTER_TEMPLATE, success="Registered successfully. Please login.")

@app.route('/merchants/login', methods=['POST'])
def login_merchant():
    data = request.get_json(silent=True)
    if not data:
        data = request.form

    email = data.get('email')
    password = data.get('password')

    with get_db() as db:
        merchant = db.execute('SELECT * FROM merchants WHERE email = ?', (email,)).fetchone()

    if merchant and check_password_hash(merchant['password'], password):
        token_payload = {
            'merchant_id': merchant['id'],
            'exp': datetime.utcnow() + timedelta(days=1)
        }
        token = jwt.encode(token_payload, JWT_SECRET, algorithm='HS256')
        
        if request.is_json:
            resp = make_response(jsonify('Login successful'), 200)
        else:
            resp = make_response(redirect(url_for('upload_page')))
        
        resp.set_cookie('AUTH_COOKIE', token, httponly=True, samesite='Lax')
        return resp

    if request.is_json:
        return jsonify({'error': 'Invalid email or password'}), 401
    return render_template_string(LOGIN_TEMPLATE, error="Invalid email or password.")

@app.route('/merchants/upload-wares', methods=['POST'])
def upload_wares():
    merchant_id = get_current_merchant_id()
    if not merchant_id:
        if request.is_json:
            return jsonify({'error': 'Unauthorized'}), 401
        return redirect(url_for('login_page'))

    data = request.get_json(silent=True)
    if not data:
        data = request.form

    csv_content = data.get('csv')
    if not csv_content:
        if request.is_json:
            return jsonify({'error': 'Missing csv data'}), 400
        return render_template_string(UPLOAD_TEMPLATE, error="CSV data is required.")

    try:
        f = io.StringIO(csv_content.strip())
        reader = csv.DictReader(f)
        
        # Check if required headers exist
        fieldnames = reader.fieldnames
        if not fieldnames or not {'name', 'description', 'price'}.issubset(set(fieldnames)):
            raise ValueError("Invalid headers")

        wares_to_insert = []
        for row in reader:
            name = row['name'].strip()
            description = row['description'].strip()
            price = float(row['price'])
            wares_to_insert.append((merchant_id, name, description, price))

        with get_db() as db:
            db.executemany('INSERT INTO wares (merchant_id, name, description, price) VALUES (?, ?, ?, ?)', wares_to_insert)
            db.commit()

    except Exception as e:
        if request.is_json:
            return jsonify({'error': f'Invalid CSV format: {str(e)}'}), 400
        return render_template_string(UPLOAD_TEMPLATE, error=f"Invalid CSV format: {str(e)}")

    if request.is_json:
        return '', 200
    return render_template_string(UPLOAD_TEMPLATE, success="Wares uploaded successfully!")

@app.route('/wares', methods=['GET'])
def get_wares():
    merchant_id = get_current_merchant_id()
    if not merchant_id:
        return redirect(url_for('login_page'))

    min_price = request.args.get('minPrice', type=float)
    max_price = request.args.get('maxPrice', type=float)

    query = '''
        SELECT wares.name, wares.description, wares.price, merchants.email 
        FROM wares 
        JOIN merchants ON wares.merchant_id = merchants.id 
        WHERE 1=1
    '''
    params = []

    if min_price is not None:
        query += ' AND wares.price >= ?'
        params.append(min_price)
    if max_price is not None:
        query += ' AND wares.price <= ?'
        params.append(max_price)

    with get_db() as db:
        wares = db.execute(query, params).fetchall()

    return render_template_string(WAREHOUSE_TEMPLATE, wares=wares)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
