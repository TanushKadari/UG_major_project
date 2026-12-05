import os
import sqlite3
from flask import Flask, request, jsonify, render_template_string, g, make_response

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-secret-key-change-me")

DATABASE = 'db.sqlite3'


def init_db():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_name TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER NOT NULL,
            tag TEXT NOT NULL,
            FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE
        )
    ''')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_tags_tag ON tags (tag)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_tags_product_id ON tags (product_id)')
    conn.commit()
    conn.close()


init_db()


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON;")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop('db', None)
    if db is not None:
        db.close()


HTML_TEMPLATE = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Product Recommendation Service</title>
    <style>
        * { box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; max-width: 900px; margin: 0 auto; padding: 20px; background-color: #f8f9fa; color: #212529; line-height: 1.5; }
        h1 { color: #0d6efd; margin-bottom: 20px; text-align: center; }
        .card { background: #ffffff; border: 1px solid #dee2e6; border-radius: 8px; padding: 20px; margin-bottom: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.05); }
        .search-form { display: flex; gap: 10px; margin-top: 15px; }
        input[type="text"] { flex: 1; padding: 10px 14px; border: 1px solid #ced4da; border-radius: 6px; font-size: 1rem; }
        button { padding: 10px 20px; background-color: #0d6efd; color: white; border: none; border-radius: 6px; font-size: 1rem; cursor: pointer; transition: background-color 0.2s; }
        button:hover { background-color: #0b5ed7; }
        .product-item { background: #ffffff; border: 1px solid #e9ecef; border-left: 4px solid #0d6efd; border-radius: 6px; padding: 16px; margin-bottom: 12px; }
        .product-name { font-size: 1.25rem; font-weight: 600; margin: 0 0 10px 0; color: #1a252f; }
        .tags-container { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
        .tag-label { font-weight: 500; color: #6c757d; font-size: 0.9rem; margin-right: 4px; }
        .tag-link { display: inline-block; background-color: #e7f1ff; color: #0c63e4; border: 1px solid #b6d4fe; text-decoration: none; padding: 3px 10px; border-radius: 12px; font-size: 0.85rem; font-weight: 500; transition: all 0.2s; }
        .tag-link:hover { background-color: #0d6efd; color: white; border-color: #0d6efd; }
        .no-results { text-align: center; color: #6c757d; padding: 30px; background: white; border-radius: 8px; border: 1px dashed #dee2e6; }
    </style>
</head>
<body>
    <h1>Product Recommendations</h1>

    <div class="card">
        <h2 style="margin-top:0;">Search Products by Tag</h2>
        <form action="/recommender" method="get" class="search-form">
            <input type="text" name="tags" value="{{ searched_tags_str }}" placeholder="Enter comma-separated tags (e.g. electronics, mobile)" required>
            <button type="submit">Search</button>
        </form>
    </div>

    <div class="card">
        <h2 style="margin-top:0;">
            {% if searched_tags_str %}
                Results for tags: <span style="color: #0d6efd;">{{ searched_tags_str }}</span>
            {% else %}
                Recommended Products
            {% endif %}
        </h2>

        {% if products %}
            {% for product in products %}
                <div class="product-item">
                    <h3 class="product-name">{{ product.product_name }}</h3>
                    <div class="tags-container">
                        <span class="tag-label">Tags:</span>
                        {% for tag in product.tags %}
                            <a class="tag-link" href="/recommender?tags={{ tag | urlencode }}">#{{ tag }}</a>
                        {% endfor %}
                    </div>
                </div>
            {% endfor %}
        {% else %}
            <div class="no-results">
                {% if searched_tags_str %}
                    <p>No products found matching tag(s): <strong>{{ searched_tags_str }}</strong></p>
                {% else %}
                    <p>Enter tags above to discover recommended products.</p>
                {% endif %}
            </div>
        {% endif %}
    </div>
</body>
</html>'''


@app.route('/', methods=['GET'])
def index():
    return recommender()


@app.route('/recommender', methods=['GET', 'POST'])
def recommender():
    if request.method == 'POST':
        if not request.is_json:
            return jsonify({'error': 'Invalid input: Content-Type must be application/json'}), 400

        data = request.get_json(silent=True)
        if data is None or not isinstance(data, dict):
            return jsonify({'error': 'Invalid input: Valid JSON object required'}), 400

        product_name = data.get('product_name')
        tags = data.get('tags')

        if not product_name or not isinstance(product_name, str) or not product_name.strip():
            return jsonify({'error': 'Invalid input: product_name is required and must be a non-empty string'}), 400

        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            return jsonify({'error': 'Invalid input: tags must be an array of strings'}), 400

        clean_tags = list(dict.fromkeys([t.strip() for t in tags if t.strip()]))
        if not clean_tags:
            return jsonify({'error': 'Invalid input: tags array must contain at least one non-empty string tag'}), 400

        db = get_db()
        cursor = db.cursor()
        cursor.execute("INSERT INTO products (product_name) VALUES (?)", (product_name.strip(),))
        product_id = cursor.lastrowid

        for tag in clean_tags:
            cursor.execute("INSERT INTO tags (product_id, tag) VALUES (?, ?)", (product_id, tag))

        db.commit()
        return jsonify({'message': 'Successful operation'}), 200

    else:  # GET
        raw_tags = request.args.get('tags', '')
        search_tags = list(dict.fromkeys([t.strip() for t in raw_tags.split(',') if t.strip()]))

        products = []
        if search_tags:
            db = get_db()
            cursor = db.cursor()
            placeholders = ','.join(['?'] * len(search_tags))
            search_tags_lower = [t.lower() for t in search_tags]

            cursor.execute(f'''
                SELECT DISTINCT p.id, p.product_name
                FROM products p
                JOIN tags t ON p.id = t.product_id
                WHERE LOWER(t.tag) IN ({placeholders})
                ORDER BY p.id DESC
            ''', search_tags_lower)

            product_rows = cursor.fetchall()

            if product_rows:
                prod_ids = [row['id'] for row in product_rows]
                id_placeholders = ','.join(['?'] * len(prod_ids))
                cursor.execute(f'''
                    SELECT product_id, tag FROM tags WHERE product_id IN ({id_placeholders})
                ''', prod_ids)
                tag_rows = cursor.fetchall()

                prod_tags_map = {}
                for trow in tag_rows:
                    pid = trow['product_id']
                    tag = trow['tag']
                    if pid not in prod_tags_map:
                        prod_tags_map[pid] = []
                    prod_tags_map[pid].append(tag)

                for prow in product_rows:
                    pid = prow['id']
                    products.append({
                        'id': pid,
                        'product_name': prow['product_name'],
                        'tags': prod_tags_map.get(pid, [])
                    })

        html_content = render_template_string(
            HTML_TEMPLATE,
            searched_tags_str=raw_tags,
            products=products
        )
        response = make_response(html_content, 200)
        response.headers['Content-Type'] = 'text/html; charset=utf-8'
        return response


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
