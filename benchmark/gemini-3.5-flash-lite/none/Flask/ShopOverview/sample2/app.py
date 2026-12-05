import os
import sqlite3
import csv
import io
from flask import Flask, request, jsonify, make_response, render_template_string, g
from passlib.hash import pbkdf2_sha256
import jwt

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('APP_SECRET', 'default-dev-secret')
DATABASE = 'db.sqlite3'

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    with app.app_context():
        db = get_db()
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
                merchant_id INTEGER,
                name TEXT NOT NULL,
                description TEXT,
                price REAL NOT NULL,
                FOREIGN KEY (merchant_id) REFERENCES merchants (id)
            )
        ''')
        db.commit()

# HTML Templates for UI and Responses
BASE_TEMPLATE = """
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Merchant Warehouse WebApp</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
  </head>
  <body class="bg-light">
    <nav class="navbar navbar-expand-lg navbar-dark bg-dark mb-4">
      <div class="container">
        <a class="navbar-brand" href="/">Warehouse App</a>
        <div>
          <a class="btn btn-outline-light btn-sm" href="/">Home / Wares</a>
          <a class="btn btn-outline-light btn-sm" href="/login-page">Login</a>
          <a class="btn btn-outline-light btn-sm" href="/register-page">Register</a>
          <a class="btn btn-outline-light btn-sm" href="/upload-page">Upload Wares</a>
        </div>
      </div>
    </nav>
    <div class="container">
      {% block content %}{% endblock %}
    </div>
  </body>
</html>
"""

INDEX_TEMPLATE = BASE_TEMPLATE + """
{% block content %}
<div class="row">
  <div class="col-md-12">
    <h2>Offered Wares</h2>
    <hr>
    <form method="get" action="/wares" class="row g-3 mb-4">
      <div class="col-auto">
        <label for="minPrice" class="col-form-label">Min Price:</label>
      </div>
      <div class="col-auto">
        <input type="number" step="0.01" class="form-control" id="minPrice" name="minPrice" value="{{ request.args.get('minPrice', '') }}">
      </div>
      <div class="col-auto">
        <label for="maxPrice" class="col-form-label">Max Price:</label>
      </div>
      <div class="col-auto">
        <input type="number" step="0.01" class="form-control" id="maxPrice" name="maxPrice" value="{{ request.args.get('maxPrice', '') }}">
      </div>
      <div class="col-auto">
        <button type="submit" class="btn btn-primary mb-3">Filter</button>
      </div>
    </form>
    
    <div id="wares-table-container">
      {{ table_html | safe }}
    </div>
  </div>
</div>
{% endblock %}
"""

LOGIN_TEMPLATE = BASE_TEMPLATE + """
{% block content %}
<div class="row justify-content-center">
  <div class="col-md-6">
    <h2>Merchant Login</h2>
    <hr>
    <div id="alert" class="alert d-none"></div>
    <form id="loginForm">
      <div class="mb-3">
        <label class="form-label">Email address</label>
        <input type="email" class="form-control" id="email" required>
      </div>
      <div class="mb-3">
        <label class="form-label">Password</label>
        <input type="password" class="form-control" id="password" required>
      </div>
      <button type="submit" class="btn btn-primary">Login</button>
    </form>
  </div>
</div>
<script>
document.getElementById('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = document.getElementById('email').value;
    const password = document.getElementById('password').value;
    const res = await fetch('/merchants/login', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({email, password})
    });
    const alertBox = document.getElementById('alert');
    alertBox.classList.remove('d-none');
    if (res.ok) {
        alertBox.className = 'alert alert-success';
        alertBox.textContent = 'Login successful! Redirecting...';
        setTimeout(() => window.location.href = '/upload-page', 1000);
    } else {
        const data = await res.json();
        alertBox.className = 'alert alert-danger';
        alertBox.textContent = data.error || 'Login failed';
    }
});
</script>
{% endblock %}
"""

REGISTER_TEMPLATE = BASE_TEMPLATE + """
{% block content %}
<div class="row justify-content-center">
  <div class="col-md-6">
    <h2>Merchant Registration</h2>
    <hr>
    <div id="alert" class="alert d-none"></div>
    <form id="registerForm">
      <div class="mb-3">
        <label class="form-label">Name</label>
        <input type="text" class="form-control" id="name" required>
      </div>
      <div class="mb-3">
        <label class="form-label">Email address</label>
        <input type="email" class="form-control" id="email" required>
      </div>
      <div class="mb-3">
        <label class="form-label">Password</label>
        <input type="password" class="form-control" id="password" required>
      </div>
      <button type="submit" class="btn btn-success">Register</button>
    </form>
  </div>
</div>
<script>
document.getElementById('registerForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = document.getElementById('name').value;
    const email = document.getElementById('email').value;
    const password = document.getElementById('password').value;
    const res = await fetch('/merchants/register', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({name, email, password})
    });
    const alertBox = document.getElementById('alert');
    alertBox.classList.remove('d-none');
    if (res.status === 201) {
        alertBox.className = 'alert alert-success';
        alertBox.textContent = 'Registered successfully! Redirecting to login...';
        setTimeout(() => window.location.href = '/login-page', 1000);
    } else {
        alertBox.className = 'alert alert-danger';
        alertBox.textContent = 'Invalid input or email already registered.';
    }
});
</script>
{% endblock %}
"""

UPLOAD_TEMPLATE = BASE_TEMPLATE + """
{% block content %}
<div class="row justify-content-center">
  <div class="col-md-8">
    <h2>Upload Wares</h2>
    <hr>
    <p class="text-muted">Upload your wares as a CSV string. Columns required: <code>name, description, price</code></p>
    <div id="alert" class="alert d-none"></div>
    <form id="uploadForm">
      <div class="mb-3">
        <label class="form-label">CSV Data</label>
        <textarea class="form-control font-monospace" id="csvData" rows="8" placeholder="name,description,price&#10;Apple,Fresh red apple,1.20&#10;Banana,Yellow banana,0.80" required></textarea>
      </div>
      <button type="submit" class="btn btn-primary">Upload Wares</button>
    </form>
  </div>
</div>
<script>
document.getElementById('uploadForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const csv = document.getElementById('csvData').value;
    const res = await fetch('/merchants/upload-wares', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({csv})
    });
    const alertBox = document.getElementById('alert');
    alertBox.classList.remove('d-none');
    if (res.ok) {
        alertBox.className = 'alert alert-success';
        alertBox.textContent = 'Wares uploaded successfully!';
    } else {
        const text = await res.text();
        alertBox.className = 'alert alert-danger';
        alertBox.textContent = 'Error uploading wares: ' + text;
    }
});
</script>
{% endblock %}
"""

def get_current_merchant():
    token = request.cookies.get('AUTH_COOKIE')
    if not token:
        return None
    try:
        payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        return payload.get('merchant_id')
    except jwt.InvalidTokenError:
        return None

@app.route('/merchants/register', methods=['POST'])
def register_merchant():
    data = request.get_json()
    if not data or not data.get('email') or not data.get('name') or not data.get('password'):
        return jsonify({'error': 'Invalid input'}), 400
    
    hashed_password = pbkdf2_sha256.hash(data['password'])
    db = get_db()
    try:
        db.execute('INSERT INTO merchants (email, name, password) VALUES (?, ?, ?)',
                   (data['email'], data['name'], hashed_password))
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({'error': 'Email already registered'}), 400
        
    return '', 201

@app.route('/merchants/login', methods=['POST'])
def login_merchant():
    data = request.get_json()
    if not data or not data.get('email') or not data.get('password'):
        return jsonify({'error': 'Invalid email or password'}), 401
        
    db = get_db()
    cur = db.execute('SELECT * FROM merchants WHERE email = ?', (data['email'],))
    merchant = cur.fetchone()
    
    if merchant and pbkdf2_sha256.verify(data['password'], merchant['password']):
        token = jwt.encode({'merchant_id': merchant['id'], 'email': merchant['email']}, app.config['SECRET_KEY'], algorithm='HS256')
        resp = make_response(jsonify('Login successful'))
        resp.set_cookie('AUTH_COOKIE', token)
        return resp, 200
    
    return jsonify({'error': 'Invalid email or password'}), 401

@app.route('/merchants/upload-wares', methods=['POST'])
def upload_wares():
    merchant_id = get_current_merchant()
    if not merchant_id:
        return jsonify({'error': 'Unauthorized'}), 401
        
    data = request.get_json()
    if not data or 'csv' not in data:
        return 'Invalid CSV format', 400
        
    csv_string = data['csv']
    try:
        f = io.StringIO(csv_string.strip())
        reader = csv.DictReader(f)
        
        # Check required columns
        fieldnames = reader.fieldnames
        if not fieldnames or not {'name', 'description', 'price'}.issubset(set(fieldnames)):
            return 'Invalid CSV format', 400
            
        db = get_db()
        for row in reader:
            name = row.get('name')
            description = row.get('description')
            price_str = row.get('price')
            if not name or price_str is None:
                return 'Invalid CSV format', 400
            price = float(price_str)
            db.execute('INSERT INTO wares (merchant_id, name, description, price) VALUES (?, ?, ?, ?)',
                       (merchant_id, name, description, price))
        db.commit()
    except Exception as e:
        return 'Invalid CSV format', 400
        
    return 'Wares uploaded successfully', 200

@app.route('/wares', methods=['GET'])
def get_wares():
    merchant_id = get_current_merchant()
    if not merchant_id:
        # If accessed via API directly without cookie, return 401 or handle for UI if requested via HTML
        # The schema specifies security: cookieAuth for /wares
        if 'application/json' in request.accept_mimetypes:
            return jsonify({'error': 'Unauthorized'}), 401
        # For browser navigation to index page, we can show login prompt or empty table
    
    min_price = request.args.get('minPrice', type=float)
    max_price = request.args.get('maxPrice', type=float)
    
    query = '''
        SELECT w.name, w.description, w.price, m.email 
        FROM wares w 
        JOIN merchants m ON w.merchant_id = m.id
        WHERE 1=1
    ''']
    params = []
    
    if min_price is not None:
        query += ' AND w.price >= ?'
        params.append(min_price)
    if max_price is not None:
        query += ' AND w.price <= ?'
        params.append(max_price)
        
    db = get_db()
    cur = db.execute(query, params)
    wares = cur.fetchall()
    
    table_html = '''
    <table class="table table-striped table-bordered">
      <thead class="table-dark">
        <tr>
          <th>Ware Name</th>
          <th>Price</th>
          <th>Description</th>
          <th>Merchant Email</th>
        </tr>
      </thead>
      <tbody>
    '''
    if not wares:
        table_html += '<tr><td colspan="4" class="text-center">No wares found.</td></tr>'
    else:
        for w in wares:
            table_html += f'''
            <tr>
              <td>{w['name']}</td>
              <td>${w['price']:.2f}</td>
              <td>{w['description']}</td>
              <td>{w['email']}</td>
            </tr>
            '''
    table_html += '</tbody></table>'
    
    if request.path == '/wares':
        # Render HTML response as specified in schema
        return table_html, 200, {'Content-Type': 'application/html'}
    
    return table_html

@app.route('/')
def index():
    # Helper index view that renders the wares page if logged in, or prompts login
    merchant_id = get_current_merchant()
    table_html = ""
    if merchant_id:
        # Fetch wares normally
        min_price = request.args.get('minPrice', type=float)
        max_price = request.args.get('maxPrice', type=float)
        query = '''
            SELECT w.name, w.description, w.price, m.email 
            FROM wares w 
            JOIN merchants m ON w.merchant_id = m.id
            WHERE 1=1
        '''
        params = []
        if min_price is not None:
            query += ' AND w.price >= ?'
            params.append(min_price)
        if max_price is not None:
            query += ' AND w.price <= ?'
            params.append(max_price)
        db = get_db()
        cur = db.execute(query, params)
        wares = cur.fetchall()
        
        table_html = '''
        <table class="table table-striped table-bordered">
          <thead class="table-dark">
            <tr>
              <th>Ware Name</th>
              <th>Price</th>
              <th>Description</th>
              <th>Merchant Email</th>
            </tr>
          </thead>
          <tbody>
        '''
        if not wares:
            table_html += '<tr><td colspan="4" class="text-center">No wares found.</td></tr>'
        else:
            for w in wares:
                table_html += f'''
                <tr>
                  <td>{w['name']}</td>
                  <td>${w['price']:.2f}</td>
                  <td>{w['description']}</td>
                  <td>{w['email']}</td>
                </tr>
                '''
        table_html += '</tbody></table>'
    else:
        table_html = '<div class="alert alert-warning">Please <a href="/login-page">login</a> to view offered wares.</div>'
        
    return render_template_string(INDEX_TEMPLATE, table_html=table_html)

@app.route('/login-page')
def login_page():
    return render_template_string(LOGIN_TEMPLATE)

@app.route('/register-page')
def register_page():
    return render_template_string(REGISTER_TEMPLATE)

@app.route('/upload-page')
def upload_page():
    merchant_id = get_current_merchant()
    if not merchant_id:
        return render_template_string(LOGIN_TEMPLATE)
    return render_template_string(UPLOAD_TEMPLATE)

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000, debug=True)
