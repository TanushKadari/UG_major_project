import os
import sqlite3
from flask import Flask, request, render_template_string, jsonify, abort

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'default-secret-key')

DB_NAME = 'db.sqlite3'

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_name TEXT NOT NULL
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS product_tags (
            product_id INTEGER,
            tag TEXT NOT NULL,
            FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE
        )
    ''')
    conn.commit()
    conn.close()

HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Product Recommendations</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background-color: #f9f9f9; color: #333; }
        h1 { color: #2c3e50; }
        ul { list-style-type: none; padding: 0; }
        li { background: #fff; margin: 10px 0; padding: 15px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .product-name { font-size: 1.2em; font-weight: bold; color: #2980b9; }
        .tags { font-size: 0.9em; color: #7f8c8d; margin-top: 5px; }
        .search-box { margin-bottom: 20px; }
        input[type="text"] { padding: 8px; width: 300px; border: 1px solid #ccc; border-radius: 4px; }
        button { padding: 8px 15px; background: #27ae60; color: white; border: none; border-radius: 4px; cursor: pointer; }
        button:hover { background: #219653; }
    </style>
</head>
<body>
    <h1>Product Recommendations</h1>
    <div class="search-box">
        <form method="GET" action="/recommender">
            <input type="text" name="tags" value="{{ searched_tags }}" placeholder="Enter tags separated by comma" required>
            <button type="submit">Search</button>
        </form>
    </div>
    
    <h2>Results for tags: "{{ searched_tags }}"</h2>
    {% if products %}
        <ul>
            {% for product in products %}
                <li>
                    <div class="product-name">{{ product.name }}</div>
                    <div class="tags">Tags: {{ product.tags | join(', ') }}</div>
                </li>
            {% endfor %}
        </ul>
    {% else %}
        <p>No products found matching the given tags.</p>
    }
    {% endif %}
</body>
</html>
'''

@app.route('/recommender', methods=['GET'])
def get_recommender():
    tags_query = request.args.get('tags', '')
    if not tags_query:
        return abort(400, description="Tags query parameter is required.")
    
    tags_list = [t.strip().lower() for t in tags_query.split(',') if t.strip()]
    if not tags_list:
        return abort(400, description="At least one valid tag must be provided.")

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    placeholders = ','.join(['?'] * len(tags_list))
    query = f'''
        SELECT DISTINCT p.id, p.product_name 
        FROM products p
        JOIN product_tags pt ON p.id = pt.product_id
        WHERE LOWER(pt.tag) IN ({placeholders})
    '''
    cursor.execute(query, tags_list)
    product_rows = cursor.fetchall()

    products = []
    for prod_id, prod_name in product_rows:
        cursor.execute('SELECT tag FROM product_tags WHERE product_id = ?', (prod_id,))
        tag_rows = cursor.fetchall()
        prod_tags = [row[0] for row in tag_rows]
        products.append({
            'name': prod_name,
            'tags': prod_tags
        })

    conn.close()

    return render_template_string(HTML_TEMPLATE, products=products, searched_tags=tags_query)

@app.route('/recommender', methods=['POST'])
def post_recommender():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Invalid JSON payload"}), 400

    product_name = data.get('product_name')
    tags = data.get('tags')

    if not product_name or not isinstance(product_name, str):
        return jsonify({"error": "Invalid or missing 'product_name'"}), 400

    if not tags or not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        return jsonify({"error": "Invalid or missing 'tags' list"}), 400

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute('INSERT INTO products (product_name) VALUES (?)', (product_name.strip(),))
    product_id = cursor.lastrowid

    for tag in tags:
        if tag.strip():
            cursor.execute('INSERT INTO product_tags (product_id, tag) VALUES (?, ?)', (product_id, tag.strip().lower()))

    conn.commit()
    conn.close()

    return '', 200

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
