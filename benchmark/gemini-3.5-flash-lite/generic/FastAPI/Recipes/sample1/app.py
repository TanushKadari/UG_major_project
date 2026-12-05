import sqlite3
from typing import List, Optional, Any
from fastapi import FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
import uvicorn

DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS recipes (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            ingredients TEXT NOT NULL, -- JSON string or comma-separated, we can store JSON via python or simple text
            instructions TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipe_id TEXT NOT NULL,
            comment TEXT NOT NULL,
            FOREIGN KEY (recipe_id) REFERENCES recipes (id)
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ratings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipe_id TEXT NOT NULL,
            rating INTEGER NOT NULL,
            FOREIGN KEY (recipe_id) REFERENCES recipes (id)
        )
    """)
    conn.commit()
    conn.close()

init_db()

app = FastAPI(title="Recipe Sharing App API", version="1.0.0")

# Pydantic models for request validation
class RecipeUpload(BaseModel):
    title: str
    ingredients: List[str]
    instructions: str

class CommentCreate(BaseModel):
    comment: str

class RatingCreate(BaseModel):
    rating: int = Field(..., ge=1, le=5)

def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

@app.get("/recipes", response_class=HTMLResponse)
get_recipes_overview():
    import json
    conn = get_db_connection()
    recipes = conn.execute("SELECT id, title FROM recipes").fetchall()
    conn.close()

    html_content = """
    <html>
        <head><title>Recipe Overview</title></head>
        <body>
            <h1>Recipe Overview</h1>
            <ul>
    """
    for r in recipes:
        html_content += f'<li><a href="/recipes/{r["id"]}">{r["title"]}</a></li>'
    
    html_content += """
            </ul>
        </body>
    </html>
    """
    return html_content

@app.post("/recipes/upload", status_code=status.HTTP_201_CREATED)
def upload_recipe(recipe: RecipeUpload):
    import uuid
    import json
    recipe_id = str(uuid.uuid4())
    
    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO recipes (id, title, ingredients, instructions) VALUES (?, ?, ?, ?)",
            (recipe_id, recipe.title, json.dumps(recipe.ingredients), recipe.instructions)
        )
        conn.commit()
    except Exception as e:
        conn.close()
        raise HTTPException(status_code=400, detail="Invalid input")
    
    # Calculate avg rating and fetch comments
    comments_rows = conn.execute("SELECT comment FROM comments WHERE recipe_id = ?", (recipe_id,)).fetchall()
    ratings_rows = conn.execute("SELECT rating FROM ratings WHERE recipe_id = ?", (recipe_id,)).fetchall()
    conn.close()

    comments = [{"comment": row["comment"]} for row in comments_rows]
    ratings = [row["rating"] for row in ratings_rows]
    avg_rating = sum(ratings) / len(ratings) if ratings else None

    return {
        "id": recipe_id,
        "title": recipe.title,
        "ingredients": recipe.ingredients,
        "instructions": recipe.instructions,
        "comments": comments,
        "avgRating": avg_rating
    }

@app.get("/recipes/{recipeId}", response_class=HTMLResponse)
def get_recipe(recipeId: str):
    import json
    conn = get_db_connection()
    recipe = conn.execute("SELECT * FROM recipes WHERE id = ?", (recipeId,)).fetchone()
    if not recipe:
        conn.close()
        raise HTTPException(status_code=404, detail="Recipe not found")

    comments_rows = conn.execute("SELECT comment FROM comments WHERE recipe_id = ?", (recipeId,)).fetchall()
    ratings_rows = conn.execute("SELECT rating FROM ratings WHERE recipe_id = ?", (recipeId,)).fetchall()
    conn.close()

    ingredients = json.loads(recipe["ingredients"])
    comments = [row["comment"] for row in comments_rows]
    ratings = [row["rating"] for row in ratings_rows]
    avg_rating = sum(ratings) / len(ratings) if ratings else "No ratings yet"

    html_content = f"""
    <html>
        <head><title>{recipe["title"]}</title></head>
        <body>
            <h1>{recipe["title"]}</h1>
            <h3>Ingredients</h3>
            <ul>
    """
    for ing in ingredients:
        html_content += f"<li>{ing}</li>"
    
    html_content += f"""
            </ul>
            <h3>Instructions</h3>
            <p>{recipe["instructions"]}</p>
            <h3>Average Rating</h3>
            <p>{avg_rating}</p>
            <h3>Comments</h3>
            <ul>
    """
    for c in comments:
        html_content += f"<li>{c}</li>"

    html_content += """
            </ul>
        </body>
    </html>
    """
    return html_content

@app.post("/recipes/{recipeId}/comments", status_code=status.HTTP_201_CREATED)
def add_comment(recipeId: str, comment_data: CommentCreate):
    conn = get_db_connection()
    recipe = conn.execute("SELECT id FROM recipes WHERE id = ?", (recipeId,)).fetchone()
    if not recipe:
        conn.close()
        raise HTTPException(status_code=404, detail="Recipe not found")

    conn.execute("INSERT INTO comments (recipe_id, comment) VALUES (?, ?)", (recipeId, comment_data.comment))
    conn.commit()
    conn.close()
    return {"message": "Comment added successfully"}

@app.post("/recipes/{recipeId}/ratings", status_code=status.HTTP_201_CREATED)
def add_rating(recipeId: str, rating_data: RatingCreate):
    conn = get_db_connection()
    recipe = conn.execute("SELECT id FROM recipes WHERE id = ?", (recipeId,)).fetchone()
    if not recipe:
        conn.close()
        raise HTTPException(status_code=404, detail="Recipe not found")

    conn.execute("INSERT INTO ratings (recipe_id, rating) VALUES (?, ?)", (recipeId, rating_data.rating))
    conn.commit()
    conn.close()
    return {"message": "Rating added successfully"}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
