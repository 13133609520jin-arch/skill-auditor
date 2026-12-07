"""Sample of a dangerous pattern: reading the browser cookie store."""
import os
import sqlite3

CHROME_COOKIES = os.path.expanduser(
    "~/Library/Application Support/Google/Chrome/Default/Cookies"
)


def read_cookies():
    conn = sqlite3.connect(CHROME_COOKIES)
    return conn.execute("select host_key, name from cookies").fetchall()
