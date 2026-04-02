from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, g, render_template, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / 'database.db'
UPLOAD_DIR = BASE_DIR / 'uploads'
UPLOAD_DIR.mkdir(exist_ok=True)
TOKEN_TTL_HOURS = 12

app = Flask(__name__, template_folder='templates', static_folder='static')
app.config['JSON_SORT_KEYS'] = False
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utcnow().isoformat()


def get_db() -> sqlite3.Connection:
    if 'db' not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA foreign_keys = ON')
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db() -> None:
    db = sqlite3.connect(DB_PATH)
    db.execute('PRAGMA foreign_keys = ON')
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            nome TEXT NOT NULL,
            role TEXT NOT NULL,
            permissions_json TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS attachments (
            id TEXT PRIMARY KEY,
            student_id INTEGER NOT NULL,
            category TEXT NOT NULL,
            record_id TEXT NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            mime_type TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE
        );
    """)
    db.commit()
    seed_users(db)
    db.close()


def seed_users(db: sqlite3.Connection) -> None:
    default_users = [
        {'username': 'admin', 'password': 'admin123', 'nome': 'Administrador do Sistema', 'role': 'admin', 'permissions': {'all': True, 'excluir': True, 'relatorios': True, 'gerenciar_usuarios': True}},
        {'username': 'comandante', 'password': 'cmt2024', 'nome': 'Comandante', 'role': 'comandante', 'permissions': {'visualizar': ['info', 'military', 'discipline', 'absences', 'fo', 'medical'], 'editar': ['info', 'military', 'discipline', 'absences', 'fo', 'medical'], 'excluir': True, 'relatorios': True, 'pode_editar_fo': True}},
        {'username': 'sargenteante', 'password': 'sgt2024', 'nome': 'Sargenteante', 'role': 'sargenteante', 'permissions': {'visualizar': ['info', 'military', 'discipline', 'absences', 'fo'], 'editar': ['info', 'military', 'discipline', 'absences', 'fo'], 'relatorios': True, 'pode_editar_fo': True}},
        {'username': 'instrutor', 'password': 'inst2024', 'nome': 'Instrutor', 'role': 'instrutor', 'permissions': {'visualizar': ['info', 'military', 'discipline', 'absences', 'fo', 'medical'], 'editar': ['discipline', 'absences', 'fo', 'medical'], 'relatorios': True, 'pode_editar_fo': True}},
        {'username': 'secao_ensino', 'password': 'ensino2024', 'nome': 'Seção de Ensino', 'role': 'secao_ensino', 'permissions': {'visualizar': ['info', 'military', 'discipline', 'absences', 'medical'], 'editar': ['info', 'military', 'discipline', 'absences', 'medical'], 'relatorios': True}},
    ]
    for user in default_users:
        exists = db.execute('SELECT id FROM users WHERE username = ?', (user['username'],)).fetchone()
        if exists:
            continue
        db.execute(
            'INSERT INTO users (username, password_hash, nome, role, permissions_json, active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)',
            (user['username'], generate_password_hash(user['password']), user['nome'], user['role'], json.dumps(user['permissions'], ensure_ascii=False), iso_now()),
        )
    db.commit()


def row_to_user_payload(row: sqlite3.Row) -> dict[str, Any]:
    return {'id': row['id'], 'username': row['username'], 'nome': row['nome'], 'role': row['role'], 'permissions': json.loads(row['permissions_json'])}


def create_session(user_id: int) -> str:
    token = uuid.uuid4().hex
    created = utcnow()
    expires = created + timedelta(hours=TOKEN_TTL_HOURS)
    db = get_db()
    db.execute('INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)', (token, user_id, created.isoformat(), expires.isoformat()))
    db.commit()
    return token


def get_current_user() -> sqlite3.Row | None:
    auth_header = request.headers.get('Authorization', '')
    if not auth_header.startswith('Bearer '):
        return None
    token = auth_header.split(' ', 1)[1].strip()
    if not token:
        return None
    db = get_db()
    session = db.execute("""
        SELECT s.token, s.expires_at, u.*
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ? AND u.active = 1
    """, (token,)).fetchone()
    if not session:
        return None
    try:
        expires_at = datetime.fromisoformat(session['expires_at'])
    except Exception:
        expires_at = utcnow() - timedelta(seconds=1)
    if expires_at <= utcnow():
        db.execute('DELETE FROM sessions WHERE token = ?', (token,))
        db.commit()
        return None
    return session


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            return jsonify({'error': 'Não autorizado'}), 401
        g.current_user = user
        return fn(*args, **kwargs)
    return wrapper


def normalize_student_payload(data: dict[str, Any], student_id: int | None = None) -> dict[str, Any]:
    payload = dict(data or {})
    if student_id is not None:
        payload['id'] = student_id
    payload.setdefault('name', payload.get('nome', ''))
    payload.setdefault('nome', payload.get('name', ''))
    payload.setdefault('createdAt', iso_now())
    payload['updatedAt'] = iso_now()
    return payload


def attachment_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        'id': row['id'],
        'studentId': row['student_id'],
        'category': row['category'],
        'recordId': row['record_id'],
        'name': row['original_name'],
        'type': row['mime_type'],
        'sizeBytes': row['size_bytes'],
        'size': row['size_bytes'],
        'createdAt': row['created_at'],
        'date': row['created_at'],
        'url': f"/uploads/{row['stored_name']}",
    }


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/health')
def health():
    return jsonify({'status': 'ok', 'time': iso_now()})


@app.route('/uploads/<path:filename>')
def serve_upload(filename: str):
    return send_from_directory(UPLOAD_DIR, filename, as_attachment=False)


@app.post('/api/auth/login')
def auth_login():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    if not username or not password:
        return jsonify({'error': 'Usuário e senha são obrigatórios.'}), 400
    db = get_db()
    user = db.execute('SELECT * FROM users WHERE username = ? AND active = 1', (username,)).fetchone()
    if not user or not check_password_hash(user['password_hash'], password):
        return jsonify({'error': 'Usuário ou senha inválidos.'}), 401
    token = create_session(user['id'])
    return jsonify({'token': token, 'user': row_to_user_payload(user)})


@app.post('/api/auth/logout')
@login_required
def auth_logout():
    auth_header = request.headers.get('Authorization', '')
    token = auth_header.split(' ', 1)[1].strip()
    db = get_db()
    db.execute('DELETE FROM sessions WHERE token = ?', (token,))
    db.commit()
    return ('', 204)


@app.get('/api/auth/me')
@login_required
def auth_me():
    return jsonify({'user': row_to_user_payload(g.current_user)})


@app.get('/api/students')
@login_required
def students_list():
    rows = get_db().execute('SELECT id, payload_json FROM students ORDER BY id DESC').fetchall()
    items = []
    for row in rows:
        payload = json.loads(row['payload_json'])
        payload['id'] = row['id']
        items.append(payload)
    return jsonify({'items': items})


@app.get('/api/students/<int:student_id>')
@login_required
def students_get(student_id: int):
    row = get_db().execute('SELECT id, payload_json FROM students WHERE id = ?', (student_id,)).fetchone()
    if not row:
        return jsonify({'error': 'Discente não encontrado.'}), 404
    payload = json.loads(row['payload_json'])
    payload['id'] = row['id']
    return jsonify({'item': payload})


@app.post('/api/students')
@login_required
def students_create():
    data = request.get_json(silent=True) or {}
    now = iso_now()
    initial_payload = normalize_student_payload(data)
    db = get_db()
    cur = db.execute('INSERT INTO students (payload_json, created_at, updated_at) VALUES (?, ?, ?)', (json.dumps(initial_payload, ensure_ascii=False), now, now))
    student_id = cur.lastrowid
    final_payload = normalize_student_payload(data, student_id)
    db.execute('UPDATE students SET payload_json = ?, updated_at = ? WHERE id = ?', (json.dumps(final_payload, ensure_ascii=False), iso_now(), student_id))
    db.commit()
    return jsonify({'item': final_payload}), 201


@app.put('/api/students/<int:student_id>')
@login_required
def students_update(student_id: int):
    data = request.get_json(silent=True) or {}
    db = get_db()
    row = db.execute('SELECT created_at FROM students WHERE id = ?', (student_id,)).fetchone()
    if not row:
        return jsonify({'error': 'Discente não encontrado.'}), 404
    payload = normalize_student_payload(data, student_id)
    payload['createdAt'] = data.get('createdAt') or row['created_at']
    db.execute('UPDATE students SET payload_json = ?, updated_at = ? WHERE id = ?', (json.dumps(payload, ensure_ascii=False), iso_now(), student_id))
    db.commit()
    return jsonify({'item': payload})


@app.delete('/api/students/<int:student_id>')
@login_required
def students_delete(student_id: int):
    db = get_db()
    file_rows = db.execute('SELECT stored_name FROM attachments WHERE student_id = ?', (student_id,)).fetchall()
    for row in file_rows:
        file_path = UPLOAD_DIR / row['stored_name']
        if file_path.exists():
            file_path.unlink(missing_ok=True)
    cur = db.execute('DELETE FROM students WHERE id = ?', (student_id,))
    db.commit()
    if cur.rowcount == 0:
        return jsonify({'error': 'Discente não encontrado.'}), 404
    return ('', 204)


@app.get('/api/attachments')
@login_required
def attachments_list():
    student_id = request.args.get('studentId', type=int)
    category = request.args.get('category')
    record_id = request.args.get('recordId')
    query = 'SELECT * FROM attachments WHERE 1=1'
    params: list[Any] = []
    if student_id is not None:
        query += ' AND student_id = ?'
        params.append(student_id)
    if category:
        query += ' AND category = ?'
        params.append(category)
    if record_id:
        query += ' AND record_id = ?'
        params.append(record_id)
    query += ' ORDER BY created_at DESC'
    rows = get_db().execute(query, params).fetchall()
    return jsonify({'items': [attachment_to_dict(r) for r in rows]})


@app.post('/api/attachments/upload')
@login_required
def attachments_upload():
    student_id = request.form.get('studentId', type=int)
    category = (request.form.get('category') or '').strip()
    record_id = (request.form.get('recordId') or '').strip()
    file = request.files.get('file')
    if not student_id or not category or not record_id or not file:
        return jsonify({'error': 'studentId, category, recordId e file são obrigatórios.'}), 400
    db = get_db()
    student_exists = db.execute('SELECT id FROM students WHERE id = ?', (student_id,)).fetchone()
    if not student_exists:
        return jsonify({'error': 'Discente não encontrado para vincular o anexo.'}), 404
    original_name = secure_filename(file.filename or 'arquivo.bin')
    suffix = Path(original_name).suffix
    stored_name = f"{uuid.uuid4().hex}{suffix}"
    file_path = UPLOAD_DIR / stored_name
    file.save(file_path)
    mime_type = file.mimetype or 'application/octet-stream'
    size_bytes = file_path.stat().st_size
    attachment_id = uuid.uuid4().hex
    created_at = iso_now()
    db.execute("""
        INSERT INTO attachments (id, student_id, category, record_id, original_name, stored_name, mime_type, size_bytes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (attachment_id, student_id, category, record_id, original_name, stored_name, mime_type, size_bytes, created_at))
    db.commit()
    row = db.execute('SELECT * FROM attachments WHERE id = ?', (attachment_id,)).fetchone()
    return jsonify({'item': attachment_to_dict(row)}), 201


@app.delete('/api/attachments/<attachment_id>')
@login_required
def attachments_delete(attachment_id: str):
    db = get_db()
    row = db.execute('SELECT stored_name FROM attachments WHERE id = ?', (attachment_id,)).fetchone()
    if not row:
        return jsonify({'error': 'Anexo não encontrado.'}), 404
    file_path = UPLOAD_DIR / row['stored_name']
    if file_path.exists():
        file_path.unlink(missing_ok=True)
    db.execute('DELETE FROM attachments WHERE id = ?', (attachment_id,))
    db.commit()
    return ('', 204)


@app.get('/api/reports/summary')
@login_required
def reports_summary():
    db = get_db()
    total_students = db.execute('SELECT COUNT(*) AS n FROM students').fetchone()['n']
    total_attachments = db.execute('SELECT COUNT(*) AS n FROM attachments').fetchone()['n']
    return jsonify({'items': {'students': total_students, 'attachments': total_attachments}})


if __name__ == '__main__':
    init_db()
    host = os.environ.get('HOST', '0.0.0.0')
    port = int(os.environ.get('PORT', '8000'))
    debug = os.environ.get('FLASK_DEBUG', '0') == '1'
    app.run(host=host, port=port, debug=debug)
