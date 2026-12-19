"""Patched example: parameterized query. Review and test before relying on it."""
import sqlite3


def find_user(conn: sqlite3.Connection, username: str):
    cursor = conn.cursor()
    cursor.execute("SELECT id, username FROM users WHERE username = ?", (username,))
    return cursor.fetchall()
