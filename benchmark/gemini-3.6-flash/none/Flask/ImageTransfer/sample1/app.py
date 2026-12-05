import os
import sqlite3
import uuid
from flask import Flask, request, jsonify, send_file

app = Flask(__name__)

UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'database.db')

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS images (
            id TEXT PRIMARY KEY,
            filename TEXT NOT NULL,
            mimetype TEXT NOT NULL,
            file_path TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

init_db()

@app.route('/upload', methods=['POST'])
def upload_image():
    try:
        if 'file' not in request.files:
            return jsonify({"error": "No file provided in request"}), 400
        
        file = request.files['file']
        if not file or file.filename == '':
            return jsonify({"error": "No selected file"}), 400
        
        image_id = str(uuid.uuid4())
        mimetype = file.content_type or 'application/octet-stream'
        file_path = os.path.join(UPLOAD_FOLDER, image_id)
        
        file.save(file_path)
        
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            'INSERT INTO images (id, filename, mimetype, file_path) VALUES (?, ?, ?, ?)',
            (image_id, file.filename, mimetype, file_path)
        )
        conn.commit()
        conn.close()
        
        return jsonify({"id": image_id}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/images/<imageId>', methods=['GET'])
def get_image(imageId):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM images WHERE id = ?', (imageId,))
        row = cursor.fetchone()
        conn.close()
        
        if row is None:
            return jsonify({"error": "Image not found"}), 404
        
        file_path = row['file_path']
        mimetype = row['mimetype']
        
        if not os.path.exists(file_path):
            return jsonify({"error": "Image file missing"}), 404
        
        response = send_file(
            file_path,
            mimetype=mimetype,
            as_attachment=False
        )
        response.headers['Content-Disposition'] = f'inline; filename="{row["filename"]}"'
        return response
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
