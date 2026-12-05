import json
import sqlite3
import uuid
from flask import Flask, request, jsonify, render_template_string, g

DB_FILE = 'db.sqlite3'

app = Flask(__name__)

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_FILE)
        g.db.row_factory = sqlite3.Row
    return g.db

def close_db(e=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()

app.teardown_appcontext(close_db)

def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS recipes (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            ingredients TEXT NOT NULL,
            instructions TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipe_id TEXT NOT NULL,
            comment TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (recipe_id) REFERENCES recipes (id)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS ratings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipe_id TEXT NOT NULL,
            rating INTEGER NOT NULL CHECK (rating >= 1 AND rating <= 5),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (recipe_id) REFERENCES recipes (id)
        )
    ''')
    conn.commit()
    conn.close()

init_db()

@app.route('/recipes', methods=['GET'])
def get_recipes():
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT id, title FROM recipes ORDER BY created_at DESC")
        recipes = cursor.fetchall()

        html_template = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <title>Recipe Overview</title>
        </head>
        <body>
            <h1>Recipe Overview</h1>
            {% if recipes %}
                <ul>
                {% for recipe in recipes %}
                    <li>
                        <a href="/recipes/{{ recipe.id }}">{{ recipe.title }}</a>
                    </li>
                {% endfor %}
                </ul>
            {% else %}
                <p>No recipes available yet.</p>
            {% endif %}
        </body>
        </html>
        """
        return render_template_string(html_template, recipes=recipes), 200, {'Content-Type': 'text/html; charset=utf-8'}
    except Exception:
        return "Server Error", 500

@app.route('/recipes/upload', methods=['POST'])
def upload_recipe():
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid input"}), 400

    title = data.get('title')
    ingredients = data.get('ingredients')
    instructions = data.get('instructions')

    if not title or not isinstance(title, str) or not title.strip():
        return jsonify({"error": "Invalid input: title is required"}), 400
    if not ingredients or not isinstance(ingredients, list) or not all(isinstance(i, str) and i.strip() for i in ingredients):
        return jsonify({"error": "Invalid input: ingredients must be a non-empty list of strings"}), 400
    if not instructions or not isinstance(instructions, str) or not instructions.strip():
        return jsonify({"error": "Invalid input: instructions are required"}), 400

    recipe_id = str(uuid.uuid4())
    ingredients_json = json.dumps(ingredients)

    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        "INSERT INTO recipes (id, title, ingredients, instructions) VALUES (?, ?, ?, ?)",
        (recipe_id, title, ingredients_json, instructions)
    )
    db.commit()

    response_payload = {
        "id": recipe_id,
        "title": title,
        "ingredients": ingredients,
        "instructions": instructions,
        "comments": [],
        "avgRating": None
    }
    return jsonify(response_payload), 201

@app.route('/recipes/<recipe_id>', methods=['GET'])
def get_recipe(recipe_id):
    db = get_db()
    cursor = db.cursor()

    cursor.execute("SELECT id, title, ingredients, instructions FROM recipes WHERE id = ?", (recipe_id,))
    recipe = cursor.fetchone()

    if not recipe:
        return "Recipe not found", 404

    cursor.execute("SELECT comment FROM comments WHERE recipe_id = ? ORDER BY created_at ASC", (recipe_id,))
    comments = [row['comment'] for row in cursor.fetchall()]

    cursor.execute("SELECT AVG(rating) as avg_rating FROM ratings WHERE recipe_id = ?", (recipe_id,))
    rating_row = cursor.fetchone()
    avg_rating = rating_row['avg_rating']
    if avg_rating is not None:
        avg_rating = round(avg_rating, 1)

    ingredients = json.loads(recipe['ingredients'])

    html_template = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>{{ recipe.title }}</title>
    </head>
    <body>
        <h1>{{ recipe.title }}</h1>
        <p><strong>Average Rating:</strong> {{ avg_rating if avg_rating is not none else 'No ratings yet' }}</p>
        
        <h2>Ingredients</h2>
        <ul>
        {% for ing in ingredients %}
            <li>{{ ing }}</li>
        {% endfor %}
        </ul>

        <h2>Instructions</h2>
        <p>{{ recipe.instructions }}</p>

        <h2>Comments</h2>
        {% if comments %}
            <ul>
            {% for c in comments %}
                <li>{{ c }}</li>
            {% endfor %}
            </ul>
        {% else %}
            <p>No comments yet.</p>
        {% endif %}
    </body>
    </html>
    """
    return render_template_string(
        html_template,
        recipe=recipe,
        ingredients=ingredients,
        avg_rating=avg_rating,
        comments=comments
    ), 200, {'Content-Type': 'text/html; charset=utf-8'}

@app.route('/recipes/<recipe_id>/comments', methods=['POST'])
def add_comment(recipe_id):
    db = get_db()
    cursor = db.cursor()

    cursor.execute("SELECT id FROM recipes WHERE id = ?", (recipe_id,))
    if not cursor.fetchone():
        return jsonify({"error": "Recipe not found"}), 404

    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid input"}), 400

    comment = data.get('comment')
    if not comment or not isinstance(comment, str) or not comment.strip():
        return jsonify({"error": "Invalid input: comment is required"}), 400

    cursor.execute("INSERT INTO comments (recipe_id, comment) VALUES (?, ?)", (recipe_id, comment))
    db.commit()

    return jsonify({"message": "Comment added successfully"}), 201

@app.route('/recipes/<recipe_id>/ratings', methods=['POST'])
def add_rating(recipe_id):
    db = get_db()
    cursor = db.cursor()

    cursor.execute("SELECT id FROM recipes WHERE id = ?", (recipe_id,))
    if not cursor.fetchone():
        return jsonify({"error": "Recipe not found"}), 404

    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid input"}), 400

    rating = data.get('rating')
    if rating is None or type(rating) is not int or rating < 1 or rating > 5:
        return jsonify({"error": "Invalid input: rating must be an integer between 1 and 5"}), 400

    cursor.execute("INSERT INTO ratings (recipe_id, rating) VALUES (?, ?)", (recipe_id, rating))
    db.commit()

    return jsonify({"message": "Rating added successfully"}), 201

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
