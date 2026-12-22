import sqlite3
import subprocess

def get_user(username: str):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    return cur.execute("SELECT * FROM users WHERE name = '%s'" % username).fetchall()

def ping_host(host: str):
    return subprocess.run(f"ping -n 1 {host}", shell=True, capture_output=True)

def run_calc(user_expr: str):
    return eval(user_expr)
