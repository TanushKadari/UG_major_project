import os
import sqlite3
from flask import Flask, request, render_template_string, Response

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default_secret_key")

DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_name TEXT NOT NULL,
            tags TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

@app.route('/recommender', methods=['GET', 'POST'])
def recommender():
    init_db()
    
    if request.method == 'POST':
        data = request.get_json(silent=True)
        if not data or 'product_name' not in data or 'tags' not in data:
            return "Invalid input", 400
        
        product_name = data['product_name']
        tags_input = data['tags']
        
        if not isinstance(product_name, str) or not isinstance(tags_input, list):
            return "Invalid input", 400
            
        # Normalize tags: strip whitespace, lowercase, and filter empty strings
        tags_list = [t.strip().lower() for t in tags_input if isinstance(t, str) and t.strip()]
        tags_str = ",".join(tags_list)
        
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO products (product_name, tags) VALUES (?, ?)", (product_name, tags_str))
        conn.commit()
        conn.close()
        
        return "Successful operation", 200

    elif request.method == 'GET':
        tags_query = request.args.get('tags')
        if not tags_query:
            return "Tags parameter is required", 400
            
        search_tags = [t.strip().lower() for t in tags_query.split(',') if t.strip()]
        
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT product_name, tags FROM products")
        rows = cursor.fetchall()
        conn.close()
        
        matched_products = []
        for product_name, tags_str in rows:
            product_tags = [t.strip().lower() for t in tags_str.split(',') if t.strip()]
            # Check if at least one search tag is present in product tags
            if any(st in product_tags for st in search_tags):
                # Generate a mock link for the product
                link = f"/product/{product_name.replace(' ', '_')}"
                matched_products.append({"name": product_name, "link": link})
                
        html_template = """
        <!doctype html>
        <html>
            <head>
                <title>Product Recommendations</title>
            </head>
            <body>
                <h1>Recommended Products</h1>
                {% if products %}
                    <ul>
                    {% for p in products %}
                        <li><a href="{{ p.link }}">{{ p.name }}</a></li>
                    {% endfor %}
                    </ul>
                {% else %}
                    <p>No products found matching the given tags.</p>
                {% endif %}
            </body>
        </html>
        """
        rendered_html = render_template_string(html_template, products=matched_products)
        return Response(rendered_html, mimetype='text/html')

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
