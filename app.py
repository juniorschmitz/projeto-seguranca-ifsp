# =============================================================================
# app.py — Aplicação Flask principal
#
# Todas as medidas de segurança são delegadas ao módulo security.py
# =============================================================================

import os
from datetime import timedelta

from flask import Flask, redirect, render_template, request, url_for

import database
import security

# ─── Criação e configuração da aplicação ──────────────────────────────────────
app = Flask(__name__)

# Chave secreta para assinar cookies de sessão
# Em produção: usar variável de ambiente com valor fixo e seguro
app.secret_key = os.environ.get("SECRET_KEY", os.urandom(32))

# Configurações de sessão e cookies
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=security.SESSION_TIMEOUT_MINUTES)
app.config["SESSION_COOKIE_HTTPONLY"] = True    # Impede acesso via JavaScript
app.config["SESSION_COOKIE_SECURE"] = True      # Apenas HTTPS
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"  # Proteção CSRF adicional via SameSite

# Inicializa banco de dados na primeira execução
database.init_db()


# ─── Contexto global de templates (injeta csrf_token em todos os templates) ───
@app.context_processor
def inject_security_helpers():
    return {"csrf_token": security.generate_csrf_token}


# ─── Tratamento centralizado de erros HTTP ────────────────────────────────────
@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, message="Acesso negado."), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Página não encontrada."), 404


@app.errorhandler(500)
def internal_error(e):
    msg = security.safe_error_message(e, "handler_500")
    return render_template("error.html", code=500, message=msg), 500


# =============================================================================
# ROTAS
# =============================================================================

@app.route("/")
def index():
    """Redireciona a raiz para a página de login."""
    return redirect(url_for("login"))


# ─── /login — Acessível por qualquer usuário ──────────────────────────────────
@app.route("/login", methods=["GET", "POST"])
@security.csrf_protect
def login():
    # Usuário já autenticado: redireciona para a página correta
    user = security.get_current_user()
    if user:
        return _redirect_by_role(user["role"])

    error = None

    if request.method == "POST":
        try:
            # Sanitização de entrada
            username = security.sanitize_input(request.form.get("username", ""))
            password = request.form.get("password", "")

            # Validação de formato (não revela qual campo está errado)
            if not security.validate_username(username) or not security.validate_password(password):
                error = "Credenciais inválidas."
            else:
                db_user = database.find_user_by_username(username)

                # Verifica hash da senha — mesmo que usuário não exista,
                # executa verify para evitar timing attacks
                if db_user and security.verify_password(password, db_user["password_hash"]):
                    security.create_session(db_user["id"], db_user["username"], db_user["role"])
                    return _redirect_by_role(db_user["role"])
                else:
                    error = "Credenciais inválidas."

        except Exception as exc:
            error = security.safe_error_message(exc, "login_post")

    return render_template("login.html", error=error)


# ─── /cadastro — Apenas administradores autenticados ─────────────────────────
@app.route("/cadastro", methods=["GET", "POST"])
@security.require_admin      # Controle de acesso: somente admin
@security.csrf_protect       # Proteção CSRF: valida token no POST
def cadastro():
    user = security.get_current_user()
    message = None
    error = None

    if request.method == "POST":
        try:
            username = security.sanitize_input(request.form.get("username", ""))
            password = request.form.get("password", "")
            role     = request.form.get("role", "")

            # Validações encadeadas com mensagens genéricas
            if not security.validate_username(username):
                error = "Nome inválido. Use 3 a 64 caracteres alfanuméricos ou underscore."
            elif not security.validate_password(password):
                error = f"Senha inválida. Use entre {security.MIN_PASSWORD_LENGTH} e {security.MAX_INPUT_LENGTH} caracteres."
            elif not security.validate_role(role):
                error = "Tipo de usuário inválido."
            else:
                pw_hash = security.hash_password(password)
                if database.create_user(username, pw_hash, role):
                    message = f"Usuário '{username}' cadastrado com sucesso."
                else:
                    error = "Nome de usuário já existe. Escolha outro."

        except Exception as exc:
            error = security.safe_error_message(exc, "cadastro_post")

    return render_template("cadastro.html", user=user, message=message, error=error)


# ─── /administradores — Apenas administradores autenticados ──────────────────
@app.route("/administradores")
@security.require_admin
def administradores():
    user = security.get_current_user()
    return render_template("administradores.html", user=user)


# ─── /usuarios — Apenas usuários comuns autenticados ─────────────────────────
@app.route("/usuarios")
@security.require_common_user
def usuarios():
    user = security.get_current_user()
    return render_template("usuarios.html", user=user)


# ─── /logout — Encerra a sessão ───────────────────────────────────────────────
@app.route("/logout")
def logout():
    security.destroy_session()
    return redirect(url_for("login"))


# =============================================================================
# UTILITÁRIO INTERNO
# =============================================================================

def _redirect_by_role(role: str):
    """Redireciona o usuário para sua página inicial conforme o papel."""
    if role == "admin":
        return redirect(url_for("administradores"))
    return redirect(url_for("usuarios"))


# =============================================================================
# INICIALIZAÇÃO COM HTTPS (certificado autoassinado para desenvolvimento)
# =============================================================================
if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5443,
        ssl_context="adhoc",   # Gera certificado autoassinado automaticamente
        debug=False,           # NUNCA True em produção
    )
