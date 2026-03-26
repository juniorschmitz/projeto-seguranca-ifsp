# =============================================================================
# database.py — Camada de acesso ao banco de dados (SQLite)
#
# Todas as consultas utilizam parâmetros (?) para prevenir SQL Injection.
# =============================================================================

import os
import sqlite3

import security

DB_PATH = os.path.join(os.path.dirname(__file__), "app.db")


def _get_connection() -> sqlite3.Connection:
    """Retorna conexão com o banco configurando row_factory para acesso por nome."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")  # Melhor concorrência
    return conn


def init_db() -> None:
    """
    Inicializa o banco de dados:
    - Cria a tabela de usuários caso não exista
    - Insere um administrador padrão para testes
    """
    with _get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT    UNIQUE NOT NULL,
                password_hash TEXT    NOT NULL,
                role          TEXT    NOT NULL CHECK(role IN ('admin', 'user')),
                created_at    TEXT    NOT NULL DEFAULT (datetime('now'))
            )
        """)
        conn.commit()

    # Administrador padrão (apenas se ainda não existir)
    if not find_user_by_username("admin"):
        create_user("admin", security.hash_password("admin123"), "admin")
        print("[INFO] Usuário administrador padrão criado: admin / admin123")


def find_user_by_username(username: str) -> sqlite3.Row | None:
    """
    Busca um usuário pelo nome de login.
    Utiliza query parametrizada — previne SQL Injection.
    """
    with _get_connection() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE username = ?",   # Parâmetro seguro
            (username,)
        ).fetchone()


def create_user(username: str, password_hash: str, role: str) -> bool:
    """
    Insere um novo usuário no banco de dados.
    Retorna True em caso de sucesso, False se o nome já existir (IntegrityError).
    Utiliza query parametrizada — previne SQL Injection.
    """
    try:
        with _get_connection() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, password_hash, role)         # Parâmetros seguros
            )
            conn.commit()
            return True
    except sqlite3.IntegrityError:
        return False
