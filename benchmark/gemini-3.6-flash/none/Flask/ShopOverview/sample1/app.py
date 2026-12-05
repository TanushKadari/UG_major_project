import os
import sqlite3
import csv
import io
import html
import jwt
from flask import Flask, request, jsonify, make_response, Response
from werkzeug.security import generate_password_hash, check_password_hash

APP_SECRET = os.environ.get("APP_SECRET", "default_secret_key_warehouses")

app = Flask(__name__)

def init_db():
    conn = sqlite3.connect("db.sqlite3")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS merchants (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS wares (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            merchant_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            price REAL NOT NULL,
            FOREIGN KEY (merchant_id) REFERENCES merchants (id)
        )
    """)
    conn.commit()
    conn.close()

init_db()

def get_current_merchant():
    cookie = request.cookies.get("AUTH_COOKIE")
    if not cookie:
        return None
    try:
        payload = jwt.decode(cookie, APP_SECRET, algorithms=["HS256"])
        merchant_id = payload.get("merchant_id")
        if not merchant_id:
            return None
        conn = sqlite3.connect("db.sqlite3")
        cursor = conn.cursor()
        cursor.execute("SELECT id, email, name FROM merchants WHERE id = ?", (merchant_id,))
        merchant = cursor.fetchone()
        conn.close()
        return merchant
    except Exception:
        return None

def is_float(value):
    try:
        float(value)
        return True
    except (ValueError, TypeError):
        return False

@app.route('/merchants/register', methods=['POST'])
def register():
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid input"}), 400

    email = data.get("email")
    name = data.get("name")
    password = data.get("password")

    if not email or not name or not password:
        return jsonify({"error": "Missing required fields"}), 400

    if not isinstance(email, str) or '@' not in email or not isinstance(name, str) or not isinstance(password, str):
        return jsonify({"error": "Invalid input types or formats"}), 400

    password_hash = generate_password_hash(password)

    try:
        conn = sqlite3.connect("db.sqlite3")
        cursor = conn.cursor()
        cursor.execute("INSERT INTO merchants (email, name, password_hash) VALUES (?, ?, ?)", (email, name, password_hash))
        conn.commit()
        conn.close()
    except sqlite3.IntegrityError:
        return jsonify({"error": "Email already registered"}), 400
    except Exception:
        return jsonify({"error": "Database error"}), 400

    return jsonify({"message": "Merchant registered successfully"}), 201

@app.route('/merchants/login', methods=['POST'])
def login():
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid email or password"}), 401

    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({"error": "Invalid email or password"}), 401

    conn = sqlite3.connect("db.sqlite3")
    cursor = conn.cursor()
    cursor.execute("SELECT id, password_hash FROM merchants WHERE email = ?", (email,))
    merchant = cursor.fetchone()
    conn.close()

    if not merchant or not check_password_hash(merchant[1], password):
        return jsonify({"error": "Invalid email or password"}), 401

    merchant_id = merchant[0]
    token = jwt.encode({"merchant_id": merchant_id, "email": email}, APP_SECRET, algorithm="HS256")

    resp = make_response(jsonify("Login successful"), 200)
    resp.set_cookie("AUTH_COOKIE", token, httponly=True)
    return resp

@app.route('/merchants/upload-wares', methods=['POST'])
def upload_wares():
    merchant = get_current_merchant()
    if not merchant:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict) or "csv" not in data:
        return jsonify({"error": "Invalid CSV format"}), 400

    csv_str = data.get("csv")
    if not isinstance(csv_str, str):
        return jsonify({"error": "Invalid CSV format"}), 400

    try:
        f = io.StringIO(csv_str.strip())
        reader = csv.reader(f)
        rows = list(reader)
        if not rows:
            return jsonify({"error": "Empty CSV"}), 400

        start_idx = 0
        first_row = [c.strip().lower() for c in rows[0]]
        if len(first_row) >= 3 and first_row[0] == "name" and first_row[1] == "description" and first_row[2] == "price":
            start_idx = 1
        elif len(first_row) >= 3 and not is_float(first_row[2]):
            start_idx = 1

        wares_to_insert = []
        for row in rows[start_idx:]:
            if not row or (len(row) == 1 and row[0].strip() == ''):
                continue
            if len(row) < 3:
                return jsonify({"error": "Invalid CSV row"}), 400
            name = row[0].strip()
            description = row[1].strip()
            price_str = row[2].strip()

            if not name or not is_float(price_str):
                return jsonify({"error": "Invalid ware entry"}), 400

            price = float(price_str)
            wares_to_insert.append((merchant[0], name, description, price))

        if not wares_to_insert:
            return jsonify({"error": "No valid wares found"}), 400

        conn = sqlite3.connect("db.sqlite3")
        cursor = conn.cursor()
        cursor.executemany(
            "INSERT INTO wares (merchant_id, name, description, price) VALUES (?, ?, ?, ?)",
            wares_to_insert
        )
        conn.commit()
        conn.close()

    except Exception:
        return jsonify({"error": "Invalid CSV format"}), 400

    return jsonify({"message": "Wares uploaded successfully"}), 200

@app.route('/wares', methods=['GET'])
def get_wares():
    merchant = get_current_merchant()
    if not merchant:
        return jsonify({"error": "Unauthorized"}), 401

    min_price_str = request.args.get('minPrice')
    max_price_str = request.args.get('maxPrice')

    query = """
        SELECT wares.name, wares.price, wares.description, merchants.email
        FROM wares
        JOIN merchants ON wares.merchant_id = merchants.id
        WHERE 1=1
    """
    params = []

    if min_price_str is not None and min_price_str != '':
        try:
            min_price = float(min_price_str)
            query += " AND wares.price >= ?"
            params.append(min_price)
        except ValueError:
            return jsonify({"error": "Invalid minPrice"}), 400

    if max_price_str is not None and max_price_str != '':
        try:
            max_price = float(max_price_str)
            query += " AND wares.price <= ?"
            params.append(max_price)
        except ValueError:
            return jsonify({"error": "Invalid maxPrice"}), 400

    query += " ORDER BY wares.id ASC"

    conn = sqlite3.connect("db.sqlite3")
    cursor = conn.cursor()
    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()

    table_rows = []
    for name, price, description, email in rows:
        table_rows.append(
            f"<tr>"
            f"<td>{html.escape(str(name))}</td>"
            f"<td>{price:.2f}</td>"
            f"<td>{html.escape(str(description))}</td>"
            f"<td>{html.escape(str(email))}</td>"
            f"</tr>"
        )

    html_content = (
        "<!DOCTYPE html>\n"
        "<html>\n"
        "<head><title>Offered Wares</title></head>\n"
        "<body>\n"
        "  <table>\n"
        "    <thead>\n"
        "      <tr>\n"
        "        <th>Name</th>\n"
        "        <th>Price</th>\n"
        "        <th>Description</th>\n"
        "        <th>Merchant Email</th>\n"
        "      </tr>\n"
        "    </thead>\n"
        "    <tbody>\n"
        f"      {''.join(table_rows)}\n"
        "    </tbody>\n"
        "  </table>\n"
        "</body>\n"
        "</html>"
    )

    return Response(html_content, mimetype='text/html', status=200)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
