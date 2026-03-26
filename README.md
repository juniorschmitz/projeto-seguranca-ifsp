# Mini App Web — Flask + SQLite

Aplicação web acadêmica com autenticação, controle de acesso por papéis e mecanismos de segurança centralizados.

---

## Requisitos

- Python 3.11 ou superior

---

## Instalação e execução

```bash
# 1. Crie e ative um ambiente virtual
python -m venv venv
source venv/bin/activate        # Linux / macOS
venv\Scripts\activate           # Windows

# 2. Instale as dependências
pip install -r requirements.txt

# 3. Execute a aplicação
python app.py
```

A aplicação estará disponível em: **https://127.0.0.1:5443**

> O navegador exibirá um aviso de certificado autoassinado — clique em "Avançado" e depois em "Prosseguir" para continuar.

---

## Usuário administrador padrão

| Usuário | Senha    |
|---------|----------|
| admin   | admin123 |

---

## URLs da aplicação

| URL                                    | Acesso permitido              |
|----------------------------------------|-------------------------------|
| https://127.0.0.1:5443/login          | Qualquer pessoa               |
| https://127.0.0.1:5443/administradores| Apenas administradores        |
| https://127.0.0.1:5443/cadastro       | Apenas administradores        |
| https://127.0.0.1:5443/usuarios       | Apenas usuários comuns        |
| https://127.0.0.1:5443/logout         | Qualquer usuário autenticado  |

---

## Estrutura do projeto

```
mini_app/
├── app.py            # Rotas Flask e configuração da aplicação
├── security.py       # Módulo centralizado de segurança (ponto único)
├── database.py       # Acesso ao banco com queries parametrizadas
├── requirements.txt  # Dependências Python
├── app.db            # Banco SQLite (gerado automaticamente)
└── templates/
    ├── base.html         # Layout base com estilos
    ├── login.html        # Página de login
    ├── cadastro.html     # Cadastro de usuários (admin)
    ├── administradores.html  # Área restrita admin
    ├── usuarios.html     # Área restrita usuário comum
    └── error.html        # Página de erro genérica
```

---

## Mecanismos de segurança implementados (todos em security.py)

| Mecanismo                        | Implementação                                                     |
|----------------------------------|-------------------------------------------------------------------|
| SQL Injection                    | Queries parametrizadas em database.py + sanitize_input()          |
| CSRF                             | Token via sessão + secrets.compare_digest + SameSite=Lax          |
| Controle de acesso (RBAC)        | Decorators require_admin / require_common_user / require_auth     |
| Sessão segura                    | session.clear() no login, timeout por inatividade (30 min)        |
| Hashing de senhas                | Argon2id via argon2-cffi (time_cost=2, memory=64MB)               |
| Erros genéricos                  | safe_error_message() + logging interno                            |
| HTTPS                            | ssl_context='adhoc' (dev) — substituir por cert real em produção  |
| Cookies seguros                  | HttpOnly=True, Secure=True, SameSite=Lax                          |
