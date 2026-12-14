"""Single-tenant local review ledger. No provider jobs or permission bindings."""
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3

from werkzeug.security import generate_password_hash

ROOT = Path(__file__).resolve().parents[1]
HOME = Path.home() / "Library/Application Support/SafeReview"
USERS = [
    ("wang", "王熠明", "developer"),
    ("zhao", "赵佳俊", "developer"),
    ("zhou", "周明", "developer"),
    ("cto", "技术负责人", "cto"),
    ("ceo", "交付审批人", "ceo"),
]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(obj):
    return hashlib.sha256(dump(obj).encode()).hexdigest()


def connect(file):
    db = sqlite3.connect(file, timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("pragma foreign_keys=on")
    return db


def initialize(folder, accounts=USERS):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    file = folder / "review.sqlite3"
    with closing(connect(file)) as db, db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id TEXT PRIMARY KEY, name TEXT, role TEXT, password TEXT);
        CREATE TABLE IF NOT EXISTS sessions(
          sid TEXT PRIMARY KEY, actor TEXT REFERENCES users, csrf TEXT, expires INTEGER);
        CREATE TABLE IF NOT EXISTS tickets(
          ticket TEXT PRIMARY KEY, sid TEXT REFERENCES sessions ON DELETE CASCADE,
          target TEXT, version INTEGER, digest TEXT, action TEXT, expires INTEGER);
        CREATE TABLE IF NOT EXISTS entries(
          id TEXT PRIMARY KEY, family TEXT, applicant TEXT REFERENCES users,
          stage TEXT, data TEXT, created TEXT);
        CREATE TABLE IF NOT EXISTS projects(
          id TEXT PRIMARY KEY, title TEXT UNIQUE, owner TEXT REFERENCES users,
          version INTEGER, spec TEXT);
        CREATE TABLE IF NOT EXISTS events(
          seq INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, actor TEXT REFERENCES users,
          action TEXT, at TEXT, trace TEXT, payload TEXT);
        CREATE TABLE IF NOT EXISTS retries(
          actor TEXT REFERENCES users, key TEXT, fingerprint TEXT, status INTEGER, body TEXT,
          PRIMARY KEY(actor,key));
        CREATE TABLE IF NOT EXISTS failures(actor TEXT, at INTEGER);
        """)
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM users").fetchone():
            lines = ["SAFE 本机联调账号 · 不可用于云平台", "http://127.0.0.1:18767/"]
            for user, name, role in accounts:
                pw = secrets.token_urlsafe(18)
                db.execute("INSERT INTO users VALUES(?,?,?,?)",
                           (user, name, role, generate_password_hash(pw, method="pbkdf2:sha256:600000")))
                lines.append(f"{name}  {role}  {user}  {pw}")
            out = os.open(folder / "本机登录.txt", os.O_WRONLY | os.O_EXCL | os.O_CREAT, 0o600)
            with os.fdopen(out, "w", encoding="utf8") as stream:
                stream.write("\n".join(lines)+"\n")
    return file
