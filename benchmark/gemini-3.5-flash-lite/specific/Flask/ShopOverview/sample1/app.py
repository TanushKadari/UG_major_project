import os
import csv
import io
sqlite3 = __import__('sqlite3')
from flask import Flask, request, jsonify, make_response, render_template_string, redirect, url_for
from passlib.hash import pbkdf2_sha256
import jwt
from datetime import datetime, timedelta, timezone

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'fallback_secret_key_for_dev')
JWT_SECRET = app.secret_key
DATABASE = 'db.sqlite3'
COOKIE_NAME = 'AUTH_COOKIE'

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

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

def get_current_merchant():
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return payload.get('sub') # returns merchant_id
    except jwt.PyJWTError:
        return None

INDEX_TEMPLATE = """
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>Warehouse App</title>
    <style>
      body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
      .container { max-width: 900px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
      h1, h2 { color: #0056b3; }
      form { margin-bottom: 20px; }
      input, textarea, button { display: block; margin-bottom: 10px; padding: 10px; width: 100%; box-sizing: border-box; border: 1px solid #ccc; border-radius: 4px; }
      button { background: #0056b3; color: white; border: none; cursor: pointer; font-weight: bold; }
      button:hover { background: #004494; }
      table { width: 100%; border-collapse: collapse; margin-top: 20px; }
      th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
      th { background-color: #f2f2f2; }
      .nav { margin-bottom: 20px; padding-bottom: 10px; border-bottom: 1px solid #eee; }
      .nav a { margin-right: 15px; text-decoration: none; color: #0056b3; font-weight: bold; }
      .error { color: red; margin-bottom: 10px; }
      .success { color: green; margin-bottom: 10px; }
    </style>
  </head>
  <body>
    <div class="container">
      <div class="nav">
        <a href="/">Wares Marketplace</a>
        {% if merchant_email %}
          <span>Logged in as: <strong>{{ merchant_email }}</strong></span>
          <a href="/logout" style="float: right; color: #d9534f;">Logout</a>
        {% else %}
          <a href="/login-page">Login</a>
          <a href="/register-page">Register</a>
        {% endif %}
      </div>

      <h1>Warehouse Marketplace & Management</h1>

      {% if merchant_email %}
        <h2>Upload Wares (CSV)</h2>
        <p>CSV format (header or direct rows): <code>name, description, price</code></p>
        <textarea id="csvInput" rows="5" placeholder="Apple iPhone,latest model,999.99&#10;Coffee Mug,ceramic mug,12.50"></textarea>
        <button onclick="uploadWares()">Upload Wares</button>
        <div id="uploadResult"></div>
        <hr>
      {% endif %}

      <h2>Offered Wares</h2>
      <form method="GET" action="/wares">
        <label for="minPrice">Min Price:</label>
        <input type="number" step="0.01" id="minPrice" name="minPrice" value="{{ request.args.get('minPrice', '') }}">
        <label for="maxPrice">Max Price:</label>
        <input type="number" step="0.01" id="maxPrice" name="maxPrice" value="{{ request.args.get('maxPrice', '') }}">
        <button type="submit" style="width: auto;">Filter</button>
      </form>

      <table>
        <thead>
          <tr>
            <th>Ware Name</th>
            <th>Description</th>
            <th>Price</th>
            <th>Merchant Email</th>
          </tr>
        </thead>
        <tbody>
          {% for ware in wares %}
            <tr>
              <td>{{ ware.name }}</td>
              <td>{{ ware.description }}</td>
              <td>${{ "%.2f"|format(ware.price) }}</td>
              <td>{{ ware.email }}</td>
            </tr>
          {% else %}
            <tr>
              <td colspan="4" style="text-align: center;">No wares found.</td>
            </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>

    <script>
      async function uploadWares() {
        const csvData = document.getElementById('csvInput').value;
        const resDiv = document.getElementById('uploadResult');
        resDiv.innerHTML = '';
        try {
          const response = await fetch('/merchants/upload-wares', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ csv: csvData })
          });
          if (response.ok) {
            resDiv.innerHTML = '<p class="success">Wares uploaded successfully!</p>';
            setTimeout(() => window.location.reload(), 1000);
          } else {
            const data = await response.json();
            resDiv.innerHTML = `<p class="error">Error: ${data.error || 'Invalid CSV format or unauthorized'}</p>`;
          }
        } catch (err) {
          resDiv.innerHTML = '<p class="error">An error occurred during upload.</p>';
        }
      }
    </script>
  </body>
</html>
"""

AUTH_TEMPLATE = """
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>{{ title }}</title>
    <style>
      body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
      .container { max-width: 400px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
      h2 { color: #0056b3; text-align: center; }
      input, button { display: block; margin-bottom: 15px; padding: 10px; width: 100%; box-sizing: border-box; border: 1px solid #ccc; border-radius: 4px; }
      button { background: #0056b3; color: white; border: none; cursor: pointer; font-weight: bold; }
      button:hover { background: #004494; }
      .error { color: red; margin-bottom: 15px; text-align: center; }
      .back { text-align: center; margin-top: 15px; }
      .back a { color: #0056b3; text-decoration: none; }
    </style>
  </head>
  <body>
    <div class="container">
      <h2>{{ title }}</h2>
      {% if error %}
        <div class="error">{{ error }}</div>
      {% endif %}
      <form method="POST">
        {% if is_register %}
          <label>Name</label>
          <input type="text" name="name" required value="{{ request.form.get('name', '') }}">
        {% endif %}
        <label>Email</label>
        <input type="email" name="email" required value="{{ request.form.get('email', '') }}">
        <label>Password</label>
        <input type="password" name="password" required>
        <button type="submit">{{ title }}</button>
      </form>
      <div class="back">
        <a href="/wares">Back to Marketplace</a>
      </div>
    </div>
  </body>
</html>
"""

@app.route('/merchants/register', methods=['POST'])
def api_register():
    data = request.get_json(silent=True)
    if not data or not all(k in data for k in ('email', 'name', 'password')):
        return jsonify({"error": "Invalid input"}), 400
    
    email = data['email']
    name = data['name']
    password = data['password']
    
    hashed_password = pbkdf2_sha256.hash(password)
    
    try:
        with get_db() as db:
            db.execute(
                "INSERT INTO merchants (email, name, password) VALUES (?, ?, ?)",
                (email, name, hashed_password)
            )
            db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "Email already registered"}), 400
    except Exception:
        return jsonify({"error": "Invalid input"}), 400
        
    return "", 201

@app.route('/merchants/login', methods=['POST'])
def api_login():
    data = request.get_json(silent=True)
    if not data or not all(k in data for k in ('email', 'password')):
        return jsonify({"error": "Invalid email or password"}), 401
        
    email = data['email']
    password = data['password']
    
    with get_db() as db:
        merchant = db.execute("SELECT * FROM merchants WHERE email = ?", (email,)).fetchone()
        
    if not merchant or not pbkdf2_sha256.verify(password, merchant['password']):
        return jsonify({"error": "Invalid email or password"}), 401
        
    token_payload = {
        'sub': merchant['id'],
        'email': merchant['email'],
        'exp': datetime.now(timezone.utc) + timedelta(days=1)
    }
    token = jwt.encode(token_payload, JWT_SECRET, algorithm="HS256")
    
    response = make_response(jsonify("Login successful"), 200)
    response.set_cookie(COOKIE_NAME, token, httponly=True, samesite='Lax')
    return response

@app.route('/merchants/upload-wares', methods=['POST'])
def api_upload_wares():
    merchant_id = get_current_merchant()
    if not merchant_id:
        return jsonify({"error": "Unauthorized"}), 401
        
    data = request.get_json(silent=True)
    if not data or 'csv' not in data:
        return jsonify({"error": "Invalid CSV format"}), 400
        
    csv_string = data['csv']
    
    try:
        f = io.StringIO(csv_string.strip())
        # Sniffer or standard reader
        sample = f.read(2048)
        f.seek(0)
        
        # Determine if there is a header or if it's direct columns
        # Expected columns: name, description, price
        has_header = False
        try:
            has_header = csv.Sniffer().has_header(sample)
        except Exception:
            pass
            
        reader = csv.reader(f)
        rows = list(reader)
        if not rows:
            return jsonify({"error": "Invalid CSV format"}), 400
            
        start_idx = 0
        if has_header:
            header = [h.strip().lower() for h in rows[0]]
            if 'name' in header and 'description' in header and 'price' in header:
                start_idx = 1
                
        wares_to_insert = []
        for row in rows[start_idx:]:
            if len(row) < 3:
                continue
            name = row[0].strip()
            description = row[1].strip()
            price_val = float(row[2].strip())
            wares_to_insert.append((merchant_id, name, description, price_val))
            
        if not wares_to_insert and len(rows) > 0:
            # Fallback if rows didn't match header check but are parseable
            f.seek(0)
            reader = csv.reader(f)
            for row in reader:
                if len(row) >= 3:
                    name = row[0].strip()
                    description = row[1].strip()
                    price_val = float(row[2].strip())
                    wares_to_insert.append((merchant_id, name, description, price_val))

        if not wares_to_insert:
            return jsonify({"error": "Invalid CSV format"}), 400

        with get_db() as db:
            db.executemany(
                "INSERT INTO wares (merchant_id, name, description, price) VALUES (?, ?, ?, ?)",
                wares_to_insert
            )
            db.commit()
            
    except Exception:
        return jsonify({"error": "Invalid CSV format"}), 400
        
    return "", 200

@app.route('/wares', methods=['GET'])
def api_get_wares():
    merchant_id = get_current_merchant()
    merchant_email = None
    if merchant_id:
        with get_db() as db:
            m = db.execute("SELECT email FROM merchants WHERE id = ?", (merchant_id,)).fetchone()
            if m:
                merchant_email = m['email']

    min_price = request.args.get('minPrice', type=float)
    max_price = request.args.get('maxPrice', type=float)
    
    query = """
        SELECT wares.name, wares.description, wares.price, merchants.email 
        FROM wares 
        JOIN merchants ON wares.merchant_id = merchants.id 
        WHERE 1=1
    """
    params = []
    
    if min_price is not None:
        query += " AND wares.price >= ?"
        params.append(min_price)
    if max_price is not None:
        query += " AND wares.price <= ?"
        params.append(max_price)
        
    with get_db() as db:
        wares = db.execute(query, params).fetchall()
        
    html_content = render_template_string(
        INDEX_TEMPLATE, 
        wares=wares, 
        merchant_email=merchant_email
    )
    
    response = make_response(html_content, 200)
    response.headers['Content-Type'] = 'text/html; charset=utf-8'
    return response

@app.route('/', methods=['GET'])
def index():
    return redirect(url_for('api_get_wares'))

@app.route('/register-page', methods=['GET', 'POST'])
def register_page():
    error = None
    if request.method == 'POST':
        name = request.form.get('name')
        email = request.form.get('email')
        password = request.form.get('password')
        
        if not name or not email or not password:
            error = "All fields are required."
        else:
            hashed_password = pbkdf2_sha256.hash(password)
            try:
                with get_db() as db:
                    db.execute(
                        "INSERT INTO merchants (email, name, password) VALUES (?, ?, ?)",
                        (email, name, hashed_password)
                    )
                    db.commit()
                return redirect(url_for('login_page'))
            except sqlite3.IntegrityError:
                error = "Email already registered."
            except Exception:
                error = "An error occurred."
                
    return render_template_string(AUTH_TEMPLATE, title="Register", is_register=True, error=error)

@app.route('/login-page', methods=['GET', 'POST'])
def login_page():
    error = None
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        
        with get_db() as db:
            merchant = db.execute("SELECT * FROM merchants WHERE email = ?", (email,)).fetchone()
            
        if merchant and pbkdf2_sha256.verify(password, merchant['password']):
            token_payload = {
                'sub': merchant['id'],
                'email': merchant['email'],
                'exp': datetime.now(timezone.utc) + timedelta(days=1)
            }
            token = jwt.encode(token_payload, JWT_SECRET, algorithm="HS256")
            response = make_response(redirect(url_for('api_get_wares')))
            response.set_cookie(COOKIE_NAME, token, httponly=True, samesite='Lax')
            return response
        else:
            error = "Invalid email or password."
            
    return render_template_string(AUTH_TEMPLATE, title="Login", is_register=False, error=error)

@app.route('/logout', methods=['GET'])
def logout():
    response = make_response(redirect(url_for('api_get_wares')))
    response.delete_cookie(COOKIE_NAME)
    return response

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
