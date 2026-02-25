# modules/database.py

from urllib.parse import urlparse
import sqlite3
import json
from config import Config
from datetime import datetime


def get_connection():
    """
    Creates and returns a database connection.
    """
    conn = sqlite3.connect(Config.DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def create_table():
    """
    Creates scan_results table if it doesn't exist.
    """
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_url TEXT,
            expanded_url TEXT,
            risk_level TEXT,
            total_score INTEGER,
            pattern_data TEXT,
            domain_data TEXT,
            redirect_data TEXT,
            scanned_at TEXT
        )
    """)

    conn.commit()
    conn.close()


def save_scan_result(result: dict):
    """
    Saves scan result into database.
    """

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scan_results (
            original_url,
            expanded_url,
            risk_level,
            total_score,
            pattern_data,
            domain_data,
            redirect_data,
            scanned_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        result.get("original_url"),
        result.get("expanded_url"),
        result.get("risk_score", {}).get("risk_level"),
        result.get("risk_score", {}).get("total_score"),
        json.dumps(result.get("pattern_analysis")),
        json.dumps(result.get("domain_info")),
        json.dumps(result.get("redirects")),
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()


def get_all_scans():
    """
    Returns all stored scan results.
    """

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM scan_results ORDER BY scanned_at DESC")
    rows = cursor.fetchall()

    conn.close()

    return [dict(row) for row in rows]

def create_report_table():
    """
    Creates reported_urls table if it doesn't exist.
    """
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS reported_urls (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            domain TEXT,
            reported_at TEXT
        )
    """)

    conn.commit()
    conn.close()

def save_reported_url(url: str):
    """
    Saves reported URL and its domain.
    """
    conn = get_connection()
    cursor = conn.cursor()

    domain = urlparse(url).netloc

    cursor.execute("""
        INSERT INTO reported_urls (url, domain, reported_at)
        VALUES (?, ?, ?)
    """, (
        url,
        domain,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()