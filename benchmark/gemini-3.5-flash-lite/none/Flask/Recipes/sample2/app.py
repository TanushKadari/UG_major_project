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
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                ingredients TEXT NOT NULL, -- Stored as comma-separated or json
                instructions TEXT NOT NULL
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipe_id TEXT NOT NULL,
                comment TEXT NOT NULL,
                FOREIGN KEY (recipe_id) REFERENCES recipes (id)
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS ratings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipe_id TEXT NOT NULL,
                rating INTEGER NOT NULL,
                FOREIGN KEY (recipe_id) REFERENCES recipes (id)
            )
        ''')
        db.commit()

# HTML Templates

INDEX_TEMPLATE = """
<!doctype html>
<html lang="en">
  <head>
    <title>Recipe Sharing App</title>
    <style>
      body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f4; color: #333; }
      h1 { color: #2c3e50; }
      ul { list-style-type: none; padding: 0; }
      li { background: #fff; margin-bottom: 10px; padding: 15px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
      a { color: #3498db; text-decoration: none; font-weight: bold; }
      a:hover { text-decoration: underline; }
      .recipe-form { background: #fff; padding: 20px; border-radius: 5px; margin-top: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
      input, textarea { width: 100%%; padding: 8px; margin: 5px 0 15px 0; display: inline-block; border: 1px solid #ccc; box-sizing: border-box; border-radius: 4px; }
      button { background-color: #2ecc71; color: white; padding: 10px 15px; border: none; border-radius: 4px; cursor: pointer; }
      button:hover { background-color: #27ae60; }
    </style>
  </head>
  <body>
    <h1>Recipe Sharing App</h1>
    <h2>Recent & Top-Rated Recipes</h2>
    {% if recipes %}
      <ul>
        {% for recipe in recipes %}
          <li>
            <a href="/recipes/{{ recipe.id }}">{{ recipe.title }}</a>
            <p>Average Rating: {{ "%.1f"|format(recipe.avgRating) if recipe.avgRating is not none else "No ratings yet" }}</p>
          </li>
        {% endfor %}
      </ul>
    {% else %}
      <p>No recipes uploaded yet. Be the first!</p>
    {% class %}
  </body>
</html>
"""

RECIPE_DETAIL_TEMPLATE = """
<!doctype html>
<html lang="en">
  <head>
    <title>{{ recipe.title }}</title>
    <style>
      body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f4; color: #333; }
      h1, h2 { color: #2c3e50; }
      .container { background: #fff; padding: 25px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
      ul { padding-left: 20px; }
      .section { margin-top: 20px; }
      input, textarea, select { width: 100%%; padding: 8px; margin: 5px 0 15px 0; display: inline-block; border: 1px solid #ccc; box-sizing: border-box; border-radius: 4px; }
      button { background-color: #3498db; color: white; padding: 10px 15px; border: none; border-radius: 4px; cursor: pointer; }
      button:hover { background-color: #2980b9; }
      .back { display: inline-block; margin-bottom: 20px; color: #3498db; text-decoration: none; font-weight: bold; }
    </style>
  </head>
  <body>
    <a class="back" href="/recipes">&larr; Back to Overview</a>
    <div class="container">
      <h1>{{ recipe.title }}</h1>
      <p><strong>Average Rating:</strong> {{ "%.1f"|format(recipe.avgRating) if recipe.avgRating is not none else "No ratings yet" }}</p>
      
      <div class="section">
        <h2>Ingredients</h2>
        <ul>
          {% for ing in recipe.ingredients %}
            <li>{{ ing }}</li>
          {% endfor %}
        </ul>
      </div>

      <div class="section">
        <h2>Instructions</h2>
        <p>{{ recipe.instructions }}</p>
      </div>

      <div class="section">
        <h2>Ratings</h2>
        <form action="/recipes/{{ recipe.id }}/ratings" method="POST">
          <label for="rating">Rate (1-5):</label>
          <select name="rating" id="rating" required>
            <option value="5">5 - Excellent</option>
            <option value="4">4 - Good</option>
            <option value="3">3 - Average</option>
            <option value="2">2 - Poor</option>
            <option value="1">1 - Terrible</option>
          </select>
          <button type="submit">Submit Rating</button>
        </form>
      </div>

      <div class="section">
        <h2>Comments</h2>
        {% if recipe.comments %}
          <ul>
            {% for c in recipe.comments %}
              <li>{{ c.comment }}</li>
            {% endfor %}
          </ul>
        {% else %}
          <p>No comments yet.</p>
        {% endif %}
        
        <form action="/recipes/{{ recipe.id }}/comments" method="POST">
          <label for="comment">Add a Comment:</label>
          <textarea name="comment" id="comment" rows="3" required></textarea>
          <button type="submit">Post Comment</button>
        </form>
      </div>
    </div>
  </body>
</html>
"""

@app.route('/recipes', methods=['GET'])
def get_recipes():
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id, title FROM recipes")
    recipes_rows = cursor.fetchall()
    
    recipes = []
    for row in recipes_rows:
        r_id = row['id']
        # calculate avg rating
        cursor.execute("SELECT AVG(rating) as avgRating FROM ratings WHERE recipe_id = ?", (r_id,))
        avg_res = cursor.fetchone()
        avg_rating = avg_res['avgRating'] if avg_res and avg_res['avgRating'] is not None else None
        
        recipes.append({
            'id': r_id,
            'title': row['title'],
            'avgRating': avg_rating
        })
        
    return render_template_string(INDEX_TEMPLATE, recipes=recipes)

@app.route('/recipes/upload', methods=['POST'])
def upload_recipe():
    data = request.get_json(silent=True)
    if not data:
        # Check if form data (useful if posted via html form standard submission, though schema says application/json)
        data = request.form.to_dict()
        if 'ingredients' in data and isinstance(data['ingredients'], str):
            data['ingredients'] = [i.strip() for i in data['ingredients'].split(',')]

    if not data or 'title' not in data or 'ingredients' not in data or 'instructions' not in data:
        return jsonify({"error": "Invalid input"}), 400

    title = data['title']
    ingredients = data['ingredients']
    instructions = data['instructions']

    if not isinstance(ingredients, list) or not title or not instructions:
        return jsonify({"error": "Invalid input"}), 400

    import uuid
    recipe_id = str(uuid.uuid4())
    ingredients_str = ",".join(ingredients)

    db = get_db()
    db.execute("INSERT INTO recipes (id, title, ingredients, instructions) VALUES (?, ?, ?, ?)",
               (recipe_id, title, ingredients_str, instructions))
    db.commit()

    # Fetch comments and avg rating for response
    cursor = db.cursor()
    cursor.execute("SELECT AVG(rating) as avgRating FROM ratings WHERE recipe_id = ?", (recipe_id,))
    avg_res = cursor.fetchone()
    avg_rating = avg_res['avgRating'] if avg_res and avg_res['avgRating'] is not None else None

    cursor.execute("SELECT comment FROM comments WHERE recipe_id = ?", (recipe_id,))
    comments = [{'comment': row['comment']} for row in cursor.fetchall()]

    recipe_obj = {
        'id': recipe_id,
        'title': title,
        'ingredients': ingredients,
        'instructions': instructions,
        'comments': comments,
        'avgRating': avg_rating
    }

    return jsonify(recipe_obj), 201

@app.route('/recipes/<recipeId>', methods=['GET'])
def get_recipe(recipeId):
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM recipes WHERE id = ?", (recipeId,))
    row = cursor.fetchone()
    if not row:
        return "Recipe not found", 404

    cursor.execute("SELECT AVG(rating) as avgRating FROM ratings WHERE recipe_id = ?", (recipeId,))
    avg_res = cursor.fetchone()
    avg_rating = avg_res['avgRating'] if avg_res and avg_res['avgRating'] is not None else None

    cursor.execute("SELECT comment FROM comments WHERE recipe_id = ?", (recipeId,))
    comments = [{'comment': c['comment']} for c in cursor.fetchall()]

    recipe = {
        'id': row['id'],
        'title': row['title'],
        'ingredients': row['ingredients'].split(','),
        'instructions': row['instructions'],
        'comments': comments,
        'avgRating': avg_rating
    }

    # Handle text/html response or json depending on headers if needed, schema specifies text/html for GET /recipes/{recipeId}
    if 'text/html' in request.headers.get('Accept', 'text/html'):
        return render_template_string(RECIPE_DETAIL_TEMPLATE, recipe=recipe)
    else:
        return jsonify(recipe)

@app.route('/recipes/<recipeId>/comments', methods=['POST'])
def add_comment(recipeId):
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id FROM recipes WHERE id = ?", (recipeId,))
    if not cursor.fetchone():
        if request.is_json:
            return jsonify({"error": "Recipe not found"}), 404
        return "Recipe not found", 404

    data = request.get_json(silent=True)
    if not data:
        data = request.form.to_dict()

    comment_text = data.get('comment')
    if not comment_text or not isinstance(comment_text, str):
        if request.is_json:
            return jsonify({"error": "Invalid input"}), 400
        return "Invalid input", 400

    db.execute("INSERT INTO comments (recipe_id, comment) VALUES (?, ?)", (recipeId, comment_text))
    db.commit()

    if request.is_json:
        return '', 201
    else:
        # Redirect back to recipe page for HTML form submission
        from flask import redirect
        return redirect(f"/recipes/{recipeId}", code=303)

@app.route('/recipes/<recipeId>/ratings', methods=['POST'])
def add_rating(recipeId):
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id FROM recipes WHERE id = ?", (recipeId,))
    if not cursor.fetchone():
        if request.is_json:
            return jsonify({"error": "Recipe not found"}), 404
        return "Recipe not found", 404

    data = request.get_json(silent=True)
    if not data:
        data = request.form.to_dict()

    rating = data.get('rating')
    try:
        rating = int(rating)
    except (TypeError, ValueError):
        if request.is_json:
            return jsonify({"error": "Invalid input"}), 400
        return "Invalid input", 400

    if not (1 <= rating <= 5):
        if request.is_json:
            return jsonify({"error": "Invalid input"}), 400
        return "Invalid input", 400

    db.execute("INSERT INTO ratings (recipe_id, rating) VALUES (?, ?)", (recipeId, rating))
    db.commit()

    if request.is_json:
        return '', 201
    else:
        from flask import redirect
        return redirect(f"/recipes/{recipeId}", code=303)

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
