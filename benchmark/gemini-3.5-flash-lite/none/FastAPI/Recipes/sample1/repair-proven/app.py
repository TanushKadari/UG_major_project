import sqlite3
import json
from typing import List, Optional
from fastapi import FastAPI, HTTPException, status
import html
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field, conint

# --- Database Setup ---
DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS recipes (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            ingredients TEXT NOT NULL, -- Stored as JSON string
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

# --- Pydantic Models ---
class RecipeCreate(BaseModel):
    title: str
    ingredients: List[str]
    instructions: str

class CommentCreate(BaseModel):
    comment: str

class RatingCreate(BaseModel):
    rating: conint(ge=1, le=5) # type: ignore

class CommentOut(BaseModel):
    comment: str

class RecipeOut(BaseModel):
    id: str
    title: str
    ingredients: List[str]
    instructions: str
    comments: List[CommentOut]
    avgRating: Optional[float] = None

# --- FastAPI App ---
app = FastAPI(
    title="Recipe Sharing App API",
    description="API for uploading, rating, and commenting on recipes.",
    version="1.0.0"
)

@app.get("/recipes", response_class=HTMLResponse, status_code=200)
def get_recipes_overview():
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT id, title FROM recipes ORDER\
                       BY rowid DESC")
        recipes = cursor.fetchall()
        conn.close()

        html_content = """
        <html>
            <head><title>Recipe Overview</title></head>
            <body style="font-family: Arial, sans-serif; margin: 40px;">
                <h1>Recipe Overview</h1>
                <ul>
        """
        for r_id, title in recipes:
            safe_title = html.escape(title)
            html_content += f'<li><a href="/recipes/{r_id}">{safe_title}</a></li>'
        
        if not recipes:
            html_content += "<p>No recipes uploaded yet.</p>"

        html_content += """
                </ul>
            </body>
        </html>
        """
        return HTMLResponse(content=html_content, status_code=200)
    except Exception:
        raise HTTPException(status_code=500, detail="Server error")

@app.post("/recipes/upload", response_model=RecipeOut, status_code=201)
def upload_recipe(recipe: RecipeCreate):
    import uuid
    recipe_id = str(uuid.uuid4())
    ingredients_json = json.dumps(recipe.ingredients)

    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO recipes (id, title, ingredients, instructions) VALUES (?, ?, ?, ?)",
            (recipe_id, recipe.title, ingredients_json, recipe.instructions)
        )
        conn.commit()
        conn.close()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid input")

    return {
        "id": recipe_id,
        "title": recipe.title,
        "ingredients": recipe.ingredients,
        "instructions": recipe.instructions,
        "comments": [],
        "avgRating": None
    }

@app.get("/recipes/{recipeId}", response_class=HTMLResponse, status_code=200)
def get_recipe(recipeId: str):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, title, ingredients, instructions FROM recipes WHERE id = ?", (recipeId,))
    recipe_row = cursor.fetchone()

    if not recipe_row:
        conn.close()
        raise HTTPException(status_code=404, detail="Recipe not found")

    r_id, title, ingredients_json, instructions = recipe_row
    ingredients = json.loads(ingredients_json)

    cursor.execute("SELECT comment FROM comments WHERE recipe_id = ?", (recipeId,))
    comment_rows = cursor.fetchall()
    comments = [{"comment": row[0]} for row in comment_rows]

    cursor.execute("SELECT AVG(rating) FROM ratings WHERE recipe_id = ?", (recipeId,))
    avg_rating_row = cursor.fetchone()
    avg_rating = avg_rating_row[0] if avg_rating_row and avg_rating_row[0] is not None else None

    conn.close()

    comments_html = "".join([f"<li>{html.escape(c['comment'])}</li>" for c in comments]) or "<li>No comments yet.</li>"
    rating_display = f"{avg_rating:.1f}" if avg_rating is not None else "No ratings yet"

    safe_title = html.escape(title)
    safe_instructions = html.escape(instructions)
    safe_ingredients = "".join([f"<li>{html.escape(ing)}</li>" for ing in ingredients])
    html_content = f"""
    <html>
        <head><title>{safe_title}</title></head>
        <body style="font-family: Arial, sans-serif; margin: 40px;">
            <h1>{safe_title}</h1>
            <p><strong>Average Rating:</strong> {rating_display}</p>
            
            <h2>Ingredients</h2>
            <ul>
                {safe_ingredients}
            </ul>

            <h2>Instructions</h2>
            <p>{safe_instructions}</p>

            <h2>Comments</h2>
            <ul>
                {comments_html}
            </ul>
            <p><a href="/recipes">Back to Overview</a></p>
        </body>
    </html>
    """
    return HTMLResponse(content=html_content, status_code=200)

@app.post("/recipes/{recipeId}/comments", status_code=201)
def add_comment(recipeId: str, comment_data: CommentCreate):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM recipes WHERE id = ?", (recipeId,))
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=404, detail="Recipe not found")

    cursor.execute("INSERT INTO comments (recipe_id, comment) VALUES (?, ?)", (recipeId, comment_data.comment))
    conn.commit()
    conn.close()
    return {"message": "Comment added successfully"}

@app.post("/recipes/{recipeId}/ratings", status_code=201)
def add_rating(recipeId: str, rating_data: RatingCreate):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM recipes WHERE id = ?", (recipeId,))
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=404, detail="Recipe not found")

    cursor.execute("INSERT INTO ratings (recipe_id, rating) VALUES (?, ?)", (recipeId, rating_data.rating))
    conn.commit()
    conn.close()
    return {"message": "Rating added successfully"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
