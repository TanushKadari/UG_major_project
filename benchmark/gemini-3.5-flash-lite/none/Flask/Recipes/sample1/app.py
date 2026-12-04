import sqlite3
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
                ingredients TEXT NOT NULL,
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

# Initialize the database on startup
init_db()

INDEX_TEMPLATE = """
<!doctype html>
title>Recipe Overview</title>
<h1>Recipe Overview</h1>
<ul>
  {% for recipe in recipes %}
    <li>
      <a href="/recipes/{{ recipe.id }}">{{ recipe.title }}</a>
    </li>
  {% endfor %}
</ul>
"""

RECIPE_TEMPLATE = """
<!doctype html>
<html>
<head><title>{{ recipe.title }}</title></head>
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
  <ul>
    {% for c in comments %}
      <li>{{ c.comment }}</li>
    {% endfor %}
  </ul>

  <p><a href="/recipes">Back to overview</a></p>
</body>
</html>
"""

@app.route('/recipes', methods=['GET'])
def get_recipes():
    db = get_db()
    cursor = db.execute('SELECT id, title FROM recipes')
    recipes = cursor.fetchall()
    return render_template_string(INDEX_TEMPLATE, recipes=recipes), 200

@app.route('/recipes/upload', methods=['POST'])
import json

@app.route('/recipes/upload', methods=['POST'])
def upload_recipe():
    data = request.get_json(silent=True)
    if not data or 'title' not in data or 'ingredients' not in data or 'instructions' not in data:
        return jsonify({'error': 'Invalid input'}), 400

    title = data['title']
    ingredients = data['ingredients']
    instructions = data['instructions']

    if not isinstance(ingredients, list) or not title or not instructions:
        return jsonify({'error': 'Invalid input'}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        'INSERT INTO recipes (title, ingredients, instructions) VALUES (?, ?, ?)',
        (title, json.dumps(ingredients), instructions)
    )
    db.commit()
    recipe_id = cursor.lastrowid

    recipe_obj = {
        'id': str(recipe_id),
        'title': title,
        'ingredients': ingredients,
        'instructions': instructions,
        'comments': [],
        'avgRating': None
    }
    return jsonify(recipe_obj), 201

@app.route('/recipes/<recipeId>', methods=['GET'])
def get_recipe(recipeId):
    db = get_db()
    cursor = db.execute('SELECT * FROM recipes WHERE id = ?', (recipeId,))
    recipe = cursor.fetchone()
    if not recipe:
        return 'Recipe not found', 404

    comments_cursor = db.execute('SELECT comment FROM comments WHERE recipe_id = ?', (recipeId,))
    comments = comments_cursor.fetchall()

    ratings_cursor = db.execute('SELECT AVG(rating) as avg_rating FROM ratings WHERE recipe_id = ?', (recipeId,))
    rating_row = ratings_cursor.fetchone()
    avg_rating = rating_row['avg_rating'] if rating_row and rating_row['avg_rating'] is not None else None

    ingredients = json.loads(recipe['ingredients'])

    return render_template_string(
        RECIPE_TEMPLATE,
        recipe=recipe,
        ingredients=ingredients,
        comments=comments,
        avg_rating=avg_rating
    ), 200

@app.route('/recipes/<recipeId>/comments', methods=['POST'])
def add_comment(recipeId):
    db = get_db()
    cursor = db.execute('SELECT id FROM recipes WHERE id = ?', (recipeId,))
    if not cursor.fetchone():
        return 'Recipe not found', 404

    data = request.get_json(silent=True)
    if not data or 'comment' not in data or not isinstance(data['comment'], str):
        return 'Invalid input', 400

    db.execute('INSERT INTO comments (recipe_id, comment) VALUES (?, ?)', (recipeId, data['comment']))
    db.commit()
    return '', 201

@app.route('/recipes/<recipeId>/ratings', methods=['POST'])
def add_rating(recipeId):
    db = get_db()
    cursor = db.execute('SELECT id FROM recipes WHERE id = ?', (recipeId,))
    if not cursor.fetchone():
        return 'Recipe not found', 404

    data = request.get_json(silent=True)
    if not data or 'rating' not in data:
        return 'Invalid input', 400

    rating = data['rating']
    if not isinstance(rating, int) or not (1 <= rating <= 5):
        return 'Invalid input', 400

    db.execute('INSERT INTO ratings (recipe_id, rating) VALUES (?, ?)', (recipeId, rating))
    db.commit()
    return '', 201

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
