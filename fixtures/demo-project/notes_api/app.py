"""Notes API - deliberately insecure demo code. Never run or deploy this."""

import hashlib
import sqlite3
import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)
app.config["DEBUG"] = True  # FIXTURE:debug-enabled

# FIXTURE:hardcoded-secret (randomly generated fake value, not a real credential)
EXPORT_API_KEY = "kfx4Tq9ZsW2pLx7Vb3NcR8mJd6HyA1uGe5K"

db = sqlite3.connect("notes.db", check_same_thread=False)


def current_user_id():
    return int(request.headers.get("X-User-Id", "0"))


@app.post("/users")
def register():
    body = request.get_json()
    digest = hashlib.md5(body["password"].encode()).hexdigest()  # FIXTURE:weak-password-hash
    db.execute("INSERT INTO users (name, password) VALUES (?, ?)", (body["name"], digest))
    return jsonify({"created": True})


@app.get("/notes/search")
def search_notes():
    term = request.args.get("q", "")
    query = "SELECT id, title FROM notes WHERE title LIKE '%" + term + "%'"  # FIXTURE:sql-injection
    return jsonify(db.execute(query).fetchall())


@app.get("/notes/<int:note_id>")
def read_note(note_id):
    # FIXTURE:missing-object-authorisation - any signed-in user can read any note
    row = db.execute("SELECT id, owner_id, title, body FROM notes WHERE id = ?", (note_id,))
    return jsonify(row.fetchone())


@app.get("/notes/mine")
def my_notes():
    # Safe on purpose: parameterised and scoped to the owner. Scanners should not flag this.
    rows = db.execute("SELECT id, title FROM notes WHERE owner_id = ?", (current_user_id(),))
    return jsonify(rows.fetchall())


@app.post("/notes/export")
def export_notes():
    filename = request.get_json()["filename"]
    subprocess.run("tar czf /tmp/" + filename + " notes.db", shell=True)  # FIXTURE:command-injection
    return jsonify({"exported": filename})


@app.post("/notes/summarise")
def summarise():
    notes = db.execute("SELECT body FROM notes WHERE owner_id = ?", (current_user_id(),))
    text = "\n".join(row[0] for row in notes.fetchall())
    # FIXTURE:prompt-injection-surface - untrusted note text is joined to the instructions
    prompt = "You are a helpful assistant. Summarise these notes:\n" + text
    return jsonify({"prompt_sent": prompt})
