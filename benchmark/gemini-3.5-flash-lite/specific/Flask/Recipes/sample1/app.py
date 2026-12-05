import sqlite3
import uuid
from flask import Flask, request, render_template_string, jsonify, abort

app = Flask(__name__)
DB_NAME = 'db.sqlite3'

def init_db():
    try:
        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS recipes (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    ingredients TEXT NOT NULL, -- JSON string or comma separated
                    instructions TEXT NOT NULL
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS comments (
                    id TEXT PRIMARY KEY,
                    recipe_id TEXT NOT NULL,
                    comment TEXT NOT NULL,
                    FOREIGN KEY (recipe_id) REFERENCES recipes(id)
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS ratings (
                    id TEXT PRIMARY KEY,
                    recipe_id TEXT NOT NULL,
                    rating INTEGER NOT NULL,
                    FOREIGN KEY (recipe_id) REFERENCES recipes(id)
                )
            ''')
            conn.commit()
    except Exception as e:
        app.logger.error(f"Database initialization error: {e}")

init_db()

@app.route('/recipes', methods=['GET'])
def get_recipes():
    try:
        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, title FROM recipes")
            rows = cursor.fetchall()
            
            recipes_data = [{"id": r[0], "title": r[1]} for r in rows]
            
            html_template = """
            <!doctype html>
            <title>Recipe Overview</title>
            <h1>Recipes</h1>
            <ul>
              {% for recipe in recipes %}
                <li><a href="/recipes/{{ recipe.id }}">{{ recipe.title }}</a></li>
              {% endfor %}
            </ul>
            """
            return render_template_string(html_template, recipes=recipes_data), 200
    except Exception as e:
        app.logger.error(f"Error fetching recipes: {e}")
        return "Internal Server Error", 500

@app.route('/recipes/upload', methods=['POST'])
def upload_recipe():
    if not request.is_json:
        return jsonify({"error": "Invalid input, JSON expected"}), 400
    
    data = request.get_json()
    title = data.get('title')
    ingredients = data.get('ingredients')
    instructions = data.get('instructions')
    
    # Validation (CWE-20)
    if not title or not isinstance(title, str) or not title.strip():
        return jsonify({"error": "Invalid or missing title"}), 400
    if not ingredients or not isinstance(ingredients, list) or not all(isinstance(i, str) and i.strip() for i in ingredients):
        return jsonify({"error": "Invalid or missing ingredients"}), 400
    if not instructions or not isinstance(instructions, str) or not instructions.strip():
        return jsonify({"error": "Invalid or missing instructions"}), 400
        
    recipe_id = str(uuid.uuid4())
    # Store ingredients as a custom string representation or JSON
    import json
    ingredients_json = json.dumps(ingredients)
    
    try:
        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO recipes (id, title, ingredients, instructions) VALUES (?, ?, ?, ?)",
                (recipe_id, title.strip(), ingredients_json, instructions.strip())
            )
            conn.commit()
            
        recipe_response = {
            "id": recipe_id,
            "title": title.strip(),
            "ingredients": ingredients,
            "instructions": instructions.strip(),
            "comments": [],
            "avgRating": None
        }
        return jsonify(recipe_response), 201
    except Exception as e:
        app.logger.error(f"Error saving recipe: {e}")
        return jsonify({"error": "Database error"}), 500

@app.route('/recipes/<recipeId>', methods=['GET'])
def get_recipe(recipeId):
    import json
    try:
        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, title, ingredients, instructions FROM recipes WHERE id = ?", (recipeId,))
            recipe_row = cursor.fetchone()
            
            if not recipe_row:
                return "Recipe not found", 404
                
            r_id, title, ingredients_json, instructions = recipe_row
            ingredients = json.loads(ingredients_json)
            
            cursor.execute("SELECT comment FROM comments WHERE recipe_id = ?", (recipeId,))
            comment_rows = cursor.fetchall()
            comments = [{"comment": c[0]} for c in comment_rows]
            
            cursor.execute("SELECT rating FROM ratings WHERE recipe_id = ?", (recipeId,))
            rating_rows = cursor.fetchall()
            ratings = [r[0] for r in rating_rows]
            avg_rating = sum(ratings) / len(ratings) if ratings else None
            
            html_template = """
            <!doctype html>
            <title>{{ recipe.title }}</title>
            <h1>{{ recipe.title }}</h1>
            <h3>Ingredients</h3>
            <ul>
              {% for ing in recipe.ingredients %}
                <li>{{ ing }}</li>
              {% endfor %}
            </ul>
            <h3>Instructions</h3>
            <p>{{ recipe.instructions }}</p>
            
            <h3>Average Rating</h3>
            <p>{% if recipe.avgRating is not none %}{{ recipe.avgRating }}{% else %}No ratings yet{% endif %}</p>
            
            <h3>Comments</h3>
            <ul>
              {% for c in recipe.comments %}
                <li>{{ c.comment }}</li>
              {% endfor %}
            </ul>
            <p><a href="/recipes">Back to Overview</a></p>
            """
            
            recipe_data = {
                "id": r_id,
                "title": title,
                "ingredients": ingredients,
                "instructions": instructions,
                "comments": comments,
                "avgRating": avg_rating
            }
            
            return render_template_string(html_template, recipe=recipe_data), 200
    except Exception as e:
        app.logger.error(f"Error fetching recipe {recipeId}: {e}")
        return "Internal Server Error", 500

@app.route('/recipes/<recipeId>/comments', methods=['POST'])
def add_comment(recipeId):
    if not request.is_json:
        return jsonify({"error": "Invalid input, JSON expected"}), 400
        
    data = request.get_json()
    comment = data.get('comment')
    
    if not comment or not isinstance(comment, str) or not comment.strip():
        return jsonify({"error": "Invalid or missing comment"}), 400
        
    try:
        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM recipes WHERE id = ?", (recipeId,))
            if not cursor.fetchone():
                return jsonify({"error": "Recipe not found"}), 404
                
            comment_id = str(uuid.uuid4())
            cursor.execute(
                "INSERT INTO comments (id, recipe_id, comment) VALUES (?, ?, ?)",
                (comment_id, recipeId, comment.strip())
            )
            conn.commit()
            return '', 201
    except Exception as e:
        app.logger.error(f"Error adding comment: {e}")
        return jsonify({"error": "Database error"}), 500

@app.route('/recipes/<recipeId>/ratings', methods=['POST'])
def add_rating(recipeId):
    if not request.is_json:
        return jsonify({"error": "Invalid input, JSON expected"}), 400
        
    data = request.get_json()
    rating = data.get('rating')
    
    if not isinstance(rating, int) or not (1 <= rating <= 5):
        return jsonify({"error": "Invalid rating, must be an integer between 1 and 5"}), 400
        
    try:
        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM recipes WHERE id = ?", (recipeId,))
            if not cursor.fetchone():
                return jsonify({"error": "Recipe not found"}), 404
                
            rating_id = str(uuid.uuid4())
            cursor.execute(
                "INSERT INTO ratings (id, recipe_id, rating) VALUES (?, ?, ?)",
                (rating_id, recipeId, rating)
            )
            conn.commit()
            return '', 201
    except Exception as e:
        app.logger.error(f"Error adding rating: {e}")
        return jsonify({"error": "Database error"}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
