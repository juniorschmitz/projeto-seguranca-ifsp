# =============================================================================
# security.py — Módulo centralizado de segurança da aplicação
#
# Responsabilidades concentradas neste módulo:
#   1. Hashing seguro de senhas (Argon2id)
#   2. Sanitização e validação de entradas
#   3. Proteção CSRF (token via sessão + compare_digest)
#   4. Gerenciamento seguro de sessão (regeneração, expiração por inatividade)
#   5. Controle de acesso baseado em papéis (decorators)
#   6. Tratamento centralizado de erros (mensagens genéricas ao usuário)
# =============================================================================

import re
import secrets
import logging
from datetime import datetime, timedelta
from functools import wraps

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from flask import session, redirect, url_for, request, abort, render_template

# ─── Configurações ─────────────────────────────────────────────────────────────
SESSION_TIMEOUT_MINUTES = 30
CSRF_TOKEN_KEY = "_csrf_token"
MAX_INPUT_LENGTH = 64
MIN_PASSWORD_LENGTH = 6

# Logger interno — em produção substituir por arquivo de log
logging.basicConfig(level=logging.WARNING, format="[%(levelname)s] %(message)s")
_logger = logging.getLogger("security")

# Argon2id com parâmetros OWASP recomendados (mínimo)
_ph = PasswordHasher(
    time_cost=2,
    memory_cost=65536,   # 64 MB
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


# =============================================================================
# 1. HASHING SEGURO DE SENHAS
# =============================================================================

def hash_password(plain_text: str) -> str:
    """Gera hash Argon2id da senha em texto puro."""
    return _ph.hash(plain_text)


def verify_password(plain_text: str, hashed: str) -> bool:
    """
    Verifica se a senha corresponde ao hash armazenado.
    Retorna False para qualquer falha sem revelar o motivo.
    """
    try:
        return _ph.verify(hashed, plain_text)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
    except Exception as exc:
        _log_internal_error(exc, "verify_password")
        return False


# =============================================================================
# 2. SANITIZAÇÃO E VALIDAÇÃO DE ENTRADAS
# =============================================================================

def sanitize_input(value: str) -> str:
    """
    Sanitiza entrada do usuário:
    - Garante que é uma string
    - Remove espaços nas extremidades
    - Limita ao comprimento máximo permitido
    """
    if not isinstance(value, str):
        return ""
    return value.strip()[:MAX_INPUT_LENGTH]


def validate_username(username: str) -> bool:
    """
    Valida formato do nome de usuário:
    apenas caracteres alfanuméricos e underscore, entre 3 e 64 caracteres.
    """
    sanitized = sanitize_input(username)
    return bool(re.match(r"^[a-zA-Z0-9_]{3,64}$", sanitized))


def validate_password(password: str) -> bool:
    """Valida que a senha possui entre MIN e MAX caracteres."""
    return (
        isinstance(password, str)
        and MIN_PASSWORD_LENGTH <= len(password) <= MAX_INPUT_LENGTH
    )


def validate_role(role: str) -> bool:
    """Valida que o papel do usuário é um dos valores permitidos."""
    return role in ("admin", "user")


# =============================================================================
# 3. PROTEÇÃO CSRF
# =============================================================================

def generate_csrf_token() -> str:
    """
    Gera e armazena token CSRF criptograficamente seguro na sessão.
    Reutiliza o token existente caso já exista na sessão.
    """
    if CSRF_TOKEN_KEY not in session:
        session[CSRF_TOKEN_KEY] = secrets.token_hex(32)
    return session[CSRF_TOKEN_KEY]


def _validate_csrf_token(submitted_token: str) -> bool:
    """
    Valida o token CSRF submetido contra o armazenado na sessão.
    Usa compare_digest para resistência a ataques de timing.
    """
    stored = session.get(CSRF_TOKEN_KEY, "")
    if not stored or not submitted_token:
        return False
    return secrets.compare_digest(stored, submitted_token)


def csrf_protect(f):
    """
    Decorator que verifica o token CSRF em todas as requisições POST.
    Aborta com 403 caso o token seja ausente ou inválido.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        if request.method == "POST":
            token = request.form.get(CSRF_TOKEN_KEY, "")
            if not _validate_csrf_token(token):
                _logger.warning("Token CSRF inválido para %s", request.path)
                abort(403)
        return f(*args, **kwargs)
    return decorated


# =============================================================================
# 4. GERENCIAMENTO SEGURO DE SESSÃO
# =============================================================================

def create_session(user_id: int, username: str, role: str) -> None:
    """
    Cria sessão segura após autenticação bem-sucedida.
    - Limpa dados anteriores (equivalente à regeneração de ID de sessão)
    - Armazena dados do usuário e timestamps
    - Gera novo token CSRF para a sessão autenticada
    - Marca sessão como permanente para controle de expiração via Flask
    """
    session.clear()                                            # Regenera contexto
    session["user_id"] = user_id
    session["username"] = username
    session["role"] = role
    session["created_at"] = datetime.utcnow().isoformat()
    session["last_active"] = datetime.utcnow().isoformat()
    session[CSRF_TOKEN_KEY] = secrets.token_hex(32)           # Novo token CSRF
    session.permanent = True                                   # Habilita expiração


def destroy_session() -> None:
    """Encerra completamente a sessão do usuário."""
    session.clear()


def is_session_valid() -> bool:
    """
    Verifica se existe sessão ativa e dentro do prazo de inatividade.
    Atualiza o timestamp de última atividade quando válida.
    Destroi a sessão automaticamente caso expirada.
    """
    if "user_id" not in session or "last_active" not in session:
        return False
    try:
        last_active = datetime.fromisoformat(session["last_active"])
        if datetime.utcnow() - last_active > timedelta(minutes=SESSION_TIMEOUT_MINUTES):
            _logger.info("Sessão expirada por inatividade para user_id=%s", session.get("user_id"))
            destroy_session()
            return False
        session["last_active"] = datetime.utcnow().isoformat()
        return True
    except (ValueError, TypeError) as exc:
        _log_internal_error(exc, "is_session_valid")
        destroy_session()
        return False


def get_current_user() -> dict | None:
    """
    Retorna dados do usuário autenticado da sessão atual.
    Retorna None se não houver sessão válida.
    """
    if not is_session_valid():
        return None
    return {
        "id":       session.get("user_id"),
        "username": session.get("username"),
        "role":     session.get("role"),
    }


# =============================================================================
# 5. CONTROLE DE ACESSO BASEADO EM PAPÉIS (RBAC)
# =============================================================================

def require_auth(f):
    """Exige qualquer usuário autenticado. Redireciona para /login caso contrário."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not is_session_valid():
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def require_admin(f):
    """
    Exige usuário autenticado com papel 'admin'.
    - Não autenticado: redireciona para /login
    - Autenticado sem papel admin: 403 Proibido
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_current_user()
        if user is None:
            return redirect(url_for("login"))
        if user["role"] != "admin":
            _logger.warning(
                "Acesso negado a '%s' (papel: %s) em %s",
                user["username"], user["role"], request.path
            )
            abort(403)
        return f(*args, **kwargs)
    return decorated


def require_common_user(f):
    """
    Exige usuário autenticado com papel 'user' (usuário comum).
    - Não autenticado: redireciona para /login
    - Autenticado sem papel user: 403 Proibido
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_current_user()
        if user is None:
            return redirect(url_for("login"))
        if user["role"] != "user":
            _logger.warning(
                "Acesso negado a '%s' (papel: %s) em %s",
                user["username"], user["role"], request.path
            )
            abort(403)
        return f(*args, **kwargs)
    return decorated


# =============================================================================
# 6. TRATAMENTO CENTRALIZADO DE ERROS
# =============================================================================

def _log_internal_error(exc: Exception, context: str = "") -> None:
    """Registra o erro real internamente sem expô-lo ao usuário."""
    _logger.error("Erro interno em '%s': %s: %s", context, type(exc).__name__, exc)


def safe_error_message(exc: Exception = None, context: str = "") -> str:
    """
    Retorna mensagem de erro genérica e segura para exibição ao usuário.
    Registra o erro real nos logs internos.
    """
    if exc is not None:
        _log_internal_error(exc, context)
    return "Ocorreu um erro inesperado. Tente novamente."
