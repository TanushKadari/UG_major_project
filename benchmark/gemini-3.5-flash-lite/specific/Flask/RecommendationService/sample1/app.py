import os
import sqlite3
from flask import Flask, request, render_template_string, jsonify, abort

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'default-secret-key')

DB_NAME = 'db.sqlite3'

def init_db():
    try:
        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS products (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    product_name TEXT NOT NULL,
                    tags TEXT NOT NULL
                )
            ''')
            conn.commit()
    except Exception as e:
        app.logger.error(f"Database initialization error: {e}")

init_db()

HTML_TEMPLATE = """
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>Product Recommendations</title>
    <style>
      body { font-family: Arial, sans-serif; margin: 40px; background: #f9f9f9; color: #333; }
      h1 { color: #444; }
      ul { list-style-type: none; padding: 0; }
      li { background: #fff; margin-bottom: 10px; padding: 15px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
      .product-name { font-weight: bold; font-size: 1.1em; }
      .tags { color: #666; font-size: 0.9em; margin-top: 5px; }
    </style>
  </head>
  <body>
    <h1>Recommended Products</h1>
    {% if products %}
      <ul>
        {% for product in products %}
          <li>
            <div class="product-name">{{ product.product_name }}</div>
            <div class="tags">Tags: {{ product.tags|join(', ') }}</div>
          </li>
        {% endfor %}
      </ul>
    {% else %}
      <p>No products found matching the provided tags.</p>
    {% endif %}
  </body>
</html>
"""

@app.route('/recommender', methods=['GET', 'POST'])
def recommender():
    if request.method == 'POST':
        try:
            data = request.get_json(silent=True)
            if not data or not isinstance(data, dict):
                return jsonify({"error": "Invalid input"}), 400
            
            product_name = data.get('product_name')
            tags = data.get('tags')

            if not product_name or not isinstance(product_name, str) or not tags or not isinstance(tags, list):
                return jsonify({"error": "Invalid input"}), 400

            # Clean and validate tags
            cleaned_tags = [str(t).strip().lower() for t in tags if str(t).strip()]
            if not cleaned_tags:
                return jsonify({"error": "Invalid input"}), 400

            tags_str = ','.join(cleaned_tags)

            with sqlite3.connect(DB_NAME) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    'INSERT INTO products (product_name, tags) VALUES (?, ?)',
                    (product_name.strip(), tags_str)
                )
                conn.commit()

            return '', 200
        except Exception as e:
            app.logger.error(f"Error processing POST request: {e}")
            return jsonify({"error": "Internal server error"}), 400

    elif request.method == 'GET':
        try:
            tags_param = request.args.get('tags', '')
            if not tags_param:
                return render_template_string(HTML_TEMPLATE, products=[])

            search_tags = [t.strip().lower() for t in tags_param.split(',') if t.strip()]
            if not search_tags:
                return render_template_string(HTML_TEMPLATE, products=[])

            with sqlite3.connect(DB_NAME) as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT product_name, tags FROM products')
                rows = cursor.fetchall()

            matched_products = []
            for row in rows:
                p_name, p_tags_str = row
                p_tags = [t.strip().lower() for t in p_tags_str.split(',')]
                # Check if at least one search tag matches product tags
                if any(st in p_tags for st in search_tags):
                    matched_products.append({
                        "product_name": p_name,
                        "tags": p_tags
                    })

            return render_template_string(HTML_TEMPLATE, products=matched_products)
        except Exception as e:
            app.logger.error(f"Error processing GET request: {e}")
            abort(500)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
