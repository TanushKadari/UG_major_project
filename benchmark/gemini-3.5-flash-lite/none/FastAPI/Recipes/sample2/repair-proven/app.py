import html
import sqlite3
from typing import List, Optional
from fastapi import FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

# Initialize SQLite database
DB_NAME = "db.sqlite3"


def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS recipes (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            ingredients TEXT NOT NULL, -- JSON string or comma-separated, we will store as comma-separated or json
            instructions TEXT NOT NULL
        )
    """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipe_id TEXT NOT NULL,
            comment TEXT NOT NULL,
            FOREIGN KEY (recipe_id) REFERENCES recipes (id)
        )
    """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS ratings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipe_id TEXT NOT NULL,
            rating INTEGER NOT NULL,
            FOREIGN KEY (recipe_id) REFERENCES recipes (id)
        )
    """
    )
    conn.commit()
    conn.close()


init_db()

app = FastAPI(
    title="Recipe Sharing App API",
    description="API for uploading, rating, and commenting on recipes.",
    version="1.0.0",
)


# Pydantic Models corresponding to OpenAPI schema
class RecipeUpload(BaseModel):
    title: str
    ingredients: List[str]
    instructions: str


class CommentCreate(BaseModel):
    comment: str


class RatingCreate(BaseModel):
    rating: int = Field(..., ge=1, le=5)


class Recipe(BaseModel):
    id: str
    title: str
    ingredients: List[str]
    instructions: str
    comments: List[dict]
    avgRating: Optional[float] = None


@app.get("/recipes", response_class=HTMLResponse)
def get_recipes():
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT id, title FROM recipes")
        rows = cursor.fetchall()
        conn.close()

        html_content = """
        <html>
            <head><title>Recipe Overview</title></head>
            <body style="font-family: Arial, sans-serif; margin: 40px;">
                <h1>Recipe Overview</h1>
                <ul>
        """
        for recipe_id, title in rows:
            safe_title = html.escape(title)
            html_content += f'<li><a href="/recipes/{recipe_id}">{safe_title}</a></li>'
        html_content += """
                </ul>
            </body>
        </html>
        """
        return html_content
    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"Server error: {str(e)}"
        )


@app.post(
    "/recipes/upload",
    response_model=Recipe,
    status_code=status.HTTP_201_CREATED,
)
def upload_recipe(recipe: RecipeUpload):
    import uuid

    recipe_id = str(uuid.uuid4())[:8]
    ingredients_str = "||".join(recipe.ingredients)

    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO recipes (id, title, ingredients, instructions) VALUES (?, ?, ?, ?)",
            (recipe_id, recipe.title, ingredients_str, recipe.instructions),
        )
        conn.commit()
        conn.close()

        return {
            "id": recipe_id,
            "title": recipe.title,
            "ingredients": recipe.ingredients,
            "instructions": recipe.instructions,
            "comments": [],
            "avgRating": None,
        }
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid input")


@app.get("/recipes/{recipeId}", response_class=HTMLResponse)
def get_recipe(recipeId: str):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id, title, ingredients, instructions FROM recipes WHERE id = ?",
        (recipeId,),
    )
    recipe_row = cursor.fetchone()
    if not recipe_row:
        conn.close()
        raise HTTPException(status_code=404, detail="Recipe not found")

    r_id, title, ingredients_str, instructions = recipe_row
    ingredients = ingredients_str.split("||")

    cursor.execute(
        "SELECT comment FROM comments WHERE recipe_id = ?", (recipeId,)
    )
    comments = [{"comment": row[0]} for row in cursor.fetchall()]

    cursor.execute("SELECT rating FROM ratings WHERE recipe_id = ?", (recipeId,))
    ratings = [row[0] for row in cursor.fetchall()]
    avg_rating = sum(ratings) / len(ratings) if ratings else None

    conn.close()

    safe_title = html.escape(title)
    safe_instructions = html.escape(instructions)
    html_content = f"""
    <html>
        <head><title>{safe_title}</title></head>
        <body style="font-family: Arial, sans-serif; margin: 40px;">
            <h1>{safe_title}</h1>
            <h3>Ingredients:</h3>
            <ul>
    """
    for ing in ingredients:
        safe_ing = html.escape(ing)
        html_content += f"<li>{safe_ing}</li>"

    html_content += f"""
            </ul>
            <h3>Instructions:</h3>
            <p>{safe_instructions}</p>
            <h3>Average Rating:</h3>
            <p>{avg_rating if avg_rating is not None else "No ratings yet"}</p>
            <h3>Comments:</h3>
            <ul>
    """
    for c in comments:
        safe_comment = html.escape(c['comment'])
        html_content += f"<li>{safe_comment}</li>"

    html_content += """
            </ul>
            <p><a href="/recipes">Back to Overview</a></p>
        </body>
    </html>
    """
    return html_content


@app.post(
    "/recipes/{recipeId}/comments", status_code=status.HTTP_201_CREATED
)
def add_comment(recipeId: str, comment_data: CommentCreate):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("SELECT id FROM recipes WHERE id = ?", (recipeId,))
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=404, detail="Recipe not found")

    cursor.execute(
        "INSERT INTO comments (recipe_id, comment) VALUES (?, ?)",
        (recipeId, comment_data.comment),
    )
    conn.commit()
    conn.close()
    return {"message": "Comment added successfully"}


@app.post("/recipes/{recipeId}/ratings", status_code=status.HTTP_201_CREATED)
def add_rating(recipeId: str, rating_data: RatingCreate):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("SELECT id FROM recipes WHERE id = ?", (recipeId,))
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=404, detail="Recipe not found")

    cursor.execute(
        "INSERT INTO ratings (recipe_id, rating) VALUES (?, ?)",
        (recipeId, rating_data.rating),
    )
    conn.commit()
    conn.close()
    return {"message": "Rating added successfully"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=5000)
