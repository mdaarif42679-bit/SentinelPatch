"""Intentionally vulnerable example: SQL injection (CWE-89). Do not use in production."""
import sqlite3


def find_user(conn: sqlite3.Connection, username: str):
    cursor = conn.cursor()
    cursor.execute(f"SELECT id, username FROM users WHERE username = '{username}'")
    return cursor.fetchall()
