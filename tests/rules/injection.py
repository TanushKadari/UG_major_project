# Semgrep rule tests. A "ruleid" annotation comment means that rule must fire
# on the next line; an "ok" annotation means it must NOT fire there.
# Run: semgrep --test --config src/securecodeai/rules/semgrep tests/rules
import os
import subprocess

import sqlalchemy
from flask import render_template_string, request


def sqli_examples(cursor, conn, name, user_id):
    # ruleid: scai-sqli-formatted-query
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
    # ruleid: scai-sqli-formatted-query
    cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)
    # ruleid: scai-sqli-formatted-query
    cursor.execute("SELECT * FROM users WHERE id = {}".format(user_id))
    # ruleid: scai-sqli-formatted-query
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    conn.execute(query)
    # ok: scai-sqli-formatted-query
    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))
    # ok: scai-sqli-formatted-query
    cursor.execute("SELECT COUNT(*) FROM users")
    # ruleid: scai-sqli-sqlalchemy-text
    conn.execute(sqlalchemy.text(f"SELECT * FROM users WHERE id = {user_id}"))
    # ok: scai-sqli-sqlalchemy-text
    conn.execute(sqlalchemy.text("SELECT * FROM users WHERE id = :id"), {"id": user_id})


def command_examples():
    host = request.args.get("host")
    # ruleid: scai-command-injection
    os.system("ping -c 1 " + host)
    # ruleid: scai-command-injection
    subprocess.run(f"nslookup {host}", shell=True)
    # ok: scai-command-injection
    subprocess.run(["ping", "-c", "1", host])
    # ok: scai-command-injection
    os.system("uptime")


def eval_examples():
    expr = request.args.get("expr")
    # ruleid: scai-code-injection-eval
    eval(expr)
    # ok: scai-code-injection-eval
    eval("1 + 1")


def ssti_examples():
    tpl = request.args.get("tpl")
    # ruleid: scai-ssti-render-template-string
    render_template_string(tpl)
    # ok: scai-ssti-render-template-string
    render_template_string("Hello {{ name }}", name=request.args.get("name"))
