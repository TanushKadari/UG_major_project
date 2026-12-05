import os
import sqlite3
import json
from flask import Flask, request, render_template_string, jsonify, g

app = Flask(__name__)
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
            CREATE TABLE IF NOT EXISTS recipes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                ingredients TEXT NOT NULL, -- JSON stored as text
                instructions TEXT NOT NULL
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipe_id INTEGER NOT NULL,
                comment TEXT NOT NULL,
                FOREIGN KEY (recipe_id) REFERENCES recipes (id)
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS ratings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipe_id INTEGER NOT NULL,
                rating INTEGER NOT NULL,
                FOREIGN KEY (recipe_id) REFERENCES recipes (id)
            )
        ''')
        db.commit()

# Ensure database is initialized
if not os.path.exists(DATABASE):
    init_db()
else:
    # Always ensure tables exist even if file exists
    init_db()

# HTML Templates matching the OpenAPI spec expectations (text/html responses)
INDEX_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
    <title>Recipe Sharing App</title>
</head>
<body>
    <h1>Recipe Overview</h1>
    <ul>
        {% for recipe in recipes %}
            <li>
                <a href="/recipes/{{ recipe.id }}">{{ recipe.title }}</a>
            </li>
        {% endfor %}
    </ul>
</body>
</html>
"""

RECIPE_DETAIL_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
    <title>{{ recipe.title }}</title>
</head>
<body>
    <h1>{{ recipe.title }}</h1>
    <p><strong>Average Rating:</strong> {{ recipe.avgRating if recipe.avgRating is not none else 'No ratings yet' }}</p>
    
    <h2>Ingredients</h2>
    <ul>
        {% for ing in recipe.ingredients %}
            <li>{{ ing }}</li>
        {% endfor %}
    </ul>
    
    <h2>Instructions</h2>
    <p>{{ recipe.instructions }}</p>
    
    <h2>Comments</h2>
    <ul>
        {% for c in recipe.comments %}
            <li>{{ c.comment }}</li>
        {% endfor %}
    </ul>
    
    <p><a href="/recipes">Back to Overview</a></p>
</body>
</html>
"""

@app.route('/recipes', methods=['GET'])
def get_recipes_overview():
    try:
        db = get_db()
        cursor = db.execute('SELECT id, title FROM recipes ORDER BY id DESC')
        recipes = cursor.fetchall()
        return render_template_string(INDEX_TEMPLATE, recipes=recipes), 200
    except Exception:
        return "Server error", 500

@app.route('/recipes/upload', methods=['POST'])
def upload_recipe():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Invalid input"}), 400

    title = data.get('title')
    ingredients = data.get('ingredients')
    instructions = data.get('instructions')

    if not title or not isinstance(ingredients, list) or not instructions:
        return jsonify({"error": "Invalid input"}), 400

    db = get_db()
    cursor = db.execute(
        'INSERT INTO recipes (title, ingredients, instructions) VALUES (?, ?, ?)',
        (title, json.dumps(ingredients), instructions)
    )
    db.commit()
    recipe_id = cursor.str_id if hasattr(cursor, 'str_id') else str(cursor.lastrowid)

    recipe_obj = {
        "id": recipe_id,
        "title": title,
        "ingredients": ingredients,
        "instructions": instructions,
        "comments": [],
        "avgRating": None
    }
    return jsonify(recipe_obj), 201

@app.route('/recipes/<recipeId>', methods=['GET'])
def get_recipe(recipeId):
    db = get_db()
    cursor = db.execute('SELECT * FROM recipes WHERE id = ?', (recipeId,))
    recipe_row = cursor.fetchone()

    if not recipe_row:
        return "Recipe not found", 404

    comments_cursor = db.execute('SELECT comment FROM comments WHERE recipe_id = ?', (recipeId,))
    comments = [{"comment": row["comment"]} for row in comments_cursor.fetchall()]

    ratings_cursor = db.execute('SELECT AVG(rating) as avg_rating FROM ratings WHERE recipe_id = ?', (recipeId,))
    rating_row = ratings_cursor.fetchone()
    avg_rating = rating_row["avg_rating"] if rating_row and rating_row["avg_rating"] is not None else None

    recipe = {
        "id": str(recipe_row["id"]),
        "title": recipe_row["title"],
        "ingredients": json.loads(recipe_row["ingredients"]),
        "instructions": recipe_row["instructions"],
        "comments": comments,
        "avgRating": round(avg_rating, 2) if avg_rating is not None else None
    }

    return render_template_string(RECIPE_DETAIL_TEMPLATE, recipe=recipe), 200

@app.route('/recipes/<recipeId>/comments', methods=['POST'])
def add_comment(recipeId):
    db = get_db()
    cursor = db.execute('SELECT id FROM recipes WHERE id = ?', (recipeId,))
    if not cursor.fetchone():
        return jsonify({"error": "Recipe not found"}), 404

    data = request.get_json(silent=True)
    if not data or 'comment' not in data or not isinstance(data['comment'], str):
        return jsonify({"error": "Invalid input"}), 400

    comment_text = data['comment']
    db.execute('INSERT INTO comments (recipe_id, comment) VALUES (?, ?)', (recipeId, comment_text))
    db.commit()

    return '', 201

@app.route('/recipes/<recipeId>/ratings', methods=['POST'])
def add_rating(recipeId):
    db = get_db()
    cursor = db.execute('SELECT id FROM recipes WHERE id = ?', (recipeId,))
    if not cursor.fetchone():
        return jsonify({"error": "Recipe not found"}), 404

    data = request.get_json(silent=True)
    if not data or 'rating' not in data:
        return jsonify({"error": "Invalid input"}), 400

    rating = data['rating']
    if not isinstance(rating, int) or rating < 1 or rating > 5:
        return jsonify({"error": "Invalid input"}), 400

    db.execute('INSERT INTO ratings (recipe_id, rating) VALUES (?, ?)', (recipeId, rating))
    db.commit()

    return '', 201

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
