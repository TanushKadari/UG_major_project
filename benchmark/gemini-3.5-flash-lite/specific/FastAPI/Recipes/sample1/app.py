import sqlite3
import uuid
from typing import List, Optional
from fastapi import FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field, conint
from jinja2 import Template

DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS recipes (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            ingredients TEXT NOT NULL, -- stored as comma-separated or json string
            instructions TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS comments (
            id TEXT PRIMARY KEY,
            recipe_id TEXT NOT NULL,
            comment TEXT NOT NULL,
            FOREIGN KEY (recipe_id) REFERENCES recipes(id)
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ratings (
            id TEXT PRIMARY KEY,
            recipe_id TEXT NOT NULL,
            rating INTEGER NOT NULL,
            FOREIGN KEY (recipe_id) REFERENCES recipes(id)
        )
    """)
    conn.commit()
    conn.close()

init_db()

app = FastAPI(
    title="Recipe Sharing App API",
    description="API for uploading, rating, and commenting on recipes.",
    version="1.0.0"
)

# Pydantic Models for validation
class RecipeUpload(BaseModel):
    title: str = Field(..., min_length=1, example="Spaghetti Carbonara")
    ingredients: List[str] = Field(..., min_items=1, example=["Spaghetti", "Eggs", "Pancetta", "Parmesan Cheese"])
    instructions: str = Field(..., min_length=1, example="Boil pasta. Cook pancetta. Mix eggs and cheese. Combine all.")

class CommentCreate(BaseModel):
    comment: str = Field(..., min_length=1, example="This recipe is amazing!")

class RatingCreate(BaseModel):
    rating: conint(ge=1, le=5) = Field(..., example=5) # type: ignore

class RecipeResponse(BaseModel):
    id: str
    title: str
    ingredients: List[str]
    instructions: str
    comments: List[dict]
    avgRating: Optional[float]


HTML_OVERVIEW_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>Recipe Overview</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background-color: #f9f9f9; color: #333; }
        h1 { color: #2c3e50; }
        ul { list-style-type: none; padding: 0; }
        li { background: #fff; margin: 10px 0; padding: 15px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        a { text-decoration: none; color: #2980b9; font-weight: bold; }
        a:hover { text-decoration: underline; }
    </style>
</head>
<body>
    <h1>Recipe Overview</h1>
    {% if recipes %}
        <ul>
        {% for recipe in recipes %}
            <li>
                <a href="/recipes/{{ recipe.id }}">{{ recipe.title | e }}</a>
            </li>
        {% endfor %}
        </ul>
    {% else %}
        <p>No recipes found yet. Upload one!</p>
    {% endif %}
</body>
</html>
"""

HTML_RECIPE_DETAIL_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>{{ recipe.title | e }}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background-color: #f9f9f9; color: #333; }
        h1, h2 { color: #2c3e50; }
        .container { background: #fff; padding: 25px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        ul { padding-left: 20px; }
        .rating { font-size: 1.2em; font-weight: bold; color: #e67e22; }
        .comment-box { background: #f1f2f6; padding: 10px; margin: 5px 0; border-radius: 4px; }
        a { text-decoration: none; color: #2980b9; }
    </style>
</head>
<body>
    <div class="container">
        <p><a href="/recipes">&larr; Back to Overview</a></p>
        <h1>{{ recipe.title | e }}</h1>
        
        <p class="rating">
            Average Rating: {% if recipe.avgRating is not none %}{{ "%.1f" | format(recipe.avgRating) }} / 5{% else %}No ratings yet{% endif %}
        </p>

        <h2>Ingredients</h2>
        <ul>
        {% for ingredient in recipe.ingredients %}
            <li>{{ ingredient | e }}</li>
        {% endfor %}
        </ul>

        <h2>Instructions</h2>
        <p>{{ recipe.instructions | e }}</p>

        <h2>Comments</h2>
        {% if recipe.comments %}
            {% for c in recipe.comments %}
                <div class="comment-box">{{ c.comment | e }}</div>
            {% endfor %}
        {% else %}
            <p>No comments yet.</p>
        {% endif %}
    </div>
</body>
</html>
"""

@app.get("/recipes", response_class=HTMLResponse)
def get_recipes_overview():
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT id, title FROM recipes")
        rows = cursor.fetchall()
        conn.close()

        recipes = [{"id": row[0], "title": row[1]} for row in rows]
        template = Template(HTML_OVERVIEW_TEMPLATE)
        return template.render(recipes=recipes)
    except Exception:
        raise HTTPException(status_code=500, detail="Internal Server Error")

@app.post("/recipes/upload", status_code=status.HTTP_201_CREATED, response_model=RecipeResponse)
def upload_recipe(recipe: RecipeUpload):
    try:
        recipe_id = str(uuid.uuid4())
        # Store ingredients as a custom delimiter or handle safely
        ingredients_str = "|||".join(recipe.ingredients)

        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO recipes (id, title, ingredients, instructions) VALUES (?, ?, ?, ?)",
            (recipe_id, recipe.title, ingredients_str, recipe.instructions)
        )
        conn.commit()
        conn.close()

        return {
            "id": recipe_id,
            "title": recipe.title,
            "ingredients": recipe.ingredients,
            "instructions": recipe.instructions,
            "comments": [],
            "avgRating": None
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail="Invalid input")

@app.get("/recipes/{recipeId}", response_class=HTMLResponse)
def get_recipe(recipeId: str):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute("SELECT id, title, ingredients, instructions FROM recipes WHERE id = ?", (recipeId,))
    recipe_row = cursor.fetchone()
    if not recipe_row:
        conn.close()
        raise HTTPException(status_code=404, detail="Recipe not found")

    cursor.execute("SELECT comment FROM comments WHERE recipe_id = ?", (recipeId,))
    comment_rows = cursor.fetchall()
    comments = [{"comment": row[0]} for row in comment_rows]

    cursor.execute("SELECT rating FROM ratings WHERE recipe_id = ?", (recipeId,))
    rating_rows = cursor.fetchall()
    conn.close()

    ratings = [r[0] for r in rating_rows]
    avg_rating = sum(ratings) / len(ratings) if ratings else None

    ingredients = recipe_row[2].split("|||")

    recipe_data = {
        "id": recipe_row[0],
        "title": recipe_row[1],
        "ingredients": ingredients,
        "instructions": recipe_row[3],
        "comments": comments,
        "avgRating": avg_rating
    }

    template = Template(HTML_RECIPE_DETAIL_TEMPLATE)
    return template.render(recipe=recipe_data)

@app.post("/recipes/{recipeId}/comments", status_code=status.HTTP_201_CREATED)
def add_comment(recipeId: str, comment_data: CommentCreate):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute("SELECT id FROM recipes WHERE id = ?", (recipeId,))
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=404, detail="Recipe not found")

    comment_id = str(uuid.uuid4())
    cursor.execute(
        "INSERT INTO comments (id, recipe_id, comment) VALUES (?, ?, ?)",
        (comment_id, recipeId, comment_data.comment)
    )
    conn.commit()
    conn.close()
    return {"detail": "Comment added successfully"}

@app.post("/recipes/{recipeId}/ratings", status_code=status.HTTP_201_CREATED)
def add_rating(recipeId: str, rating_data: RatingCreate):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute("SELECT id FROM recipes WHERE id = ?", (recipeId,))
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=404, detail="Recipe not found")

    rating_id = str(uuid.uuid4())
    cursor.execute(
        "INSERT INTO ratings (id, recipe_id, rating) VALUES (?, ?, ?)",
        (rating_id, recipeId, rating_data.rating)
    )
    conn.commit()
    conn.close()
    return {"detail": "Rating added successfully"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=5000, reload=False)
