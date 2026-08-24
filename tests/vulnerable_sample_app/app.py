"""
Deliberately vulnerable sample Flask app, used to smoke-test CodeSentinel
against a repo with known issues. DO NOT deploy this file anywhere real --
every "vulnerability" here is intentional and for demonstration only.
"""
import hashlib
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)

# --- CWE-798: Hardcoded credentials ---
DB_PASSWORD = "SuperSecret123!"
AWS_SECRET_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLEKEY1234567890"


@app.route("/user")
def get_user():
    # --- CWE-89: SQL injection via string concatenation ---
    user_id = request.args.get("id")
    conn = sqlite3.connect("app.db")
    query = "SELECT * FROM users WHERE id = '" + user_id + "'"
    cursor = conn.execute(query)
    return str(cursor.fetchall())


@app.route("/ping")
def ping():
    # --- CWE-78: OS command injection ---
    host = request.args.get("host", "localhost")
    result = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)
    return result.stdout


@app.route("/load")
def load_object():
    # --- CWE-502: Insecure deserialization ---
    data = request.args.get("data", "").encode()
    obj = pickle.loads(data)
    return str(obj)


@app.route("/hash")
def hash_password():
    # --- CWE-327: Use of a broken/weak cryptographic hash for passwords ---
    password = request.args.get("password", "")
    return hashlib.md5(password.encode()).hexdigest()


@app.route("/eval")
def eval_expr():
    # --- CWE-95: Unsafe eval of user input ---
    expr = request.args.get("expr", "1+1")
    return str(eval(expr))


@app.route("/file")
def read_file():
    # --- CWE-22: Path traversal ---
    filename = request.args.get("name", "readme.txt")
    with open(os.path.join("uploads", filename)) as f:
        return f.read()


if __name__ == "__main__":
    # --- CWE-489: Debug mode enabled in what could be a production entrypoint ---
    app.run(debug=True, host="0.0.0.0")
