import os
import sqlite3
from flask import Flask, request, render_template_string, Response

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-secret-key")

DATABASE = "db.sqlite3"


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                product_name TEXT NOT NULL
            )
        """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS product_tags (
                product_id INTEGER,
                tag TEXT NOT NULL,
                FOREIGN KEY (product_id) REFERENCES products (id)
            )
        """
        )
        db.commit()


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
      li { background: #fff; margin: 10px 0; padding: 15px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
      .tags { font-size: 0.9em; color: #777; margin-top: 5px; }
      .tag { background: #e1e1e1; padding: 2px 6px; border-radius: 3px; margin-right: 4px; }
      .search-info { font-style: italic; margin-bottom: 20px; }
    </style>
  </head>
  <body>
    <h1>Product Recommendations</h1>
    <div class="search-info">Searched tags: <strong>{{ query_tags }}</strong></div>
    
    {% if products %}
      <ul>
        {% for product in products %}
          <li>
            <strong>{{ product.product_name }}</strong>
            <div class="tags">
              Tags: 
              {% for tag in product.tags %}
                <span class="tag">{{ tag }}</span>
              {% endfor %}
            </div>
          </li>
        {% endfor %}
      </ul>
    {% else %}
      <p>No products found matching the provided tags.</p>
    {% endif %}
  </body>
</html>
"""


@app.route("/recommender", methods=["GET", "POST"])
def recommender():
    if request.method == "POST":
        data = request.get_json(silent=True)
        if not data:
            return "Invalid input: missing JSON", 400

        product_name = data.get("product_name")
        tags = data.get("tags")

        if not product_name or not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            return "Invalid input: 'product_name' must be string and 'tags' must be a list of strings", 400

        with get_db() as db:
            cursor = db.cursor()
            cursor.execute(
                "INSERT INTO products (product_name) VALUES (?)", (product_name,)
            )
            product_id = cursor.lastrowid
            for tag in tags:
                cursor.execute(
                    "INSERT INTO product_tags (product_id, tag) VALUES (?, ?)",
                    (product_id, tag.strip()),
                )
            db.commit()

        return "", 200

    elif request.method == "GET":
        tags_param = request.args.get("tags", "")
        if not tags_param:
            return "Missing required query parameter 'tags'", 400

        search_tags = [t.strip() for t in tags_param.split(",") if t.strip()]

        if not search_tags:
            return "No valid tags provided", 400

        with get_db() as db:
            # Construct dynamic query to match at least one of the provided tags
            placeholders = ",".join(["?"] * len(search_tags))
            query = f"""
                SELECT DISTINCT p.id, p.product_name 
                FROM products p
                JOIN product_tags pt ON p.id = pt.product_id
                WHERE pt.tag IN ({placeholders})
            """
            cursor = db.cursor()
            cursor.execute(query, search_tags)
            product_rows = cursor.fetchall()

            products = []
            for row in product_rows:
                p_id = row["id"]
                p_name = row["product_name"]
                
                t_cursor = db.cursor()
                t_cursor.execute("SELECT tag FROM product_tags WHERE product_id = ?", (p_id,))
                p_tags = [t["tag"] for t in t_cursor.fetchall()]
                
                products.append({
                    "product_name": p_name,
                    "tags": p_tags
                })

        rendered_html = render_template_string(
            HTML_TEMPLATE, query_tags=tags_param, products=products
        )
        return Response(rendered_html, mimetype="text/html")


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
