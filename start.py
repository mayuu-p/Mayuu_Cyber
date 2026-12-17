import os, sys, urllib.parse
import psycopg
from psycopg import sql
from psycopg.rows import dict_row

admin_url=os.environ["DATABASE_URL"]
app_user=os.getenv("APP_DB_USER","mayuu_app")
app_password=os.environ["APP_DB_PASSWORD"]
if len(app_password)<24: raise RuntimeError("APP_DB_PASSWORD must be at least 24 characters")

with psycopg.connect(admin_url, row_factory=dict_row) as conn:
    conn.execute(open("schema.sql",encoding="utf-8").read())
    exists=conn.execute("SELECT 1 FROM pg_roles WHERE rolname=%s",(app_user,)).fetchone()
    if exists:
        conn.execute(sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT").format(sql.Identifier(app_user),sql.Literal(app_password)))
    else:
        conn.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT").format(sql.Identifier(app_user),sql.Literal(app_password)))
    dbname=conn.execute("SELECT current_database() AS name").fetchone()["name"]
    conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(dbname),sql.Identifier(app_user)))
    conn.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(app_user)))
    conn.execute(sql.SQL("GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO {}").format(sql.Identifier(app_user)))
    conn.execute(sql.SQL("GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO {}").format(sql.Identifier(app_user)))
    conn.execute(sql.SQL("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT,INSERT,UPDATE,DELETE ON TABLES TO {}").format(sql.Identifier(app_user)))
    conn.commit()

parts=urllib.parse.urlsplit(admin_url)
host=parts.hostname or "localhost"
port=(":"+str(parts.port)) if parts.port else ""
dbpath=parts.path
userinfo=urllib.parse.quote(app_user,safe="")+":"+urllib.parse.quote(app_password,safe="")
runtime_url=urllib.parse.urlunsplit((parts.scheme,userinfo+"@"+host+port,dbpath,parts.query,parts.fragment))
os.environ["DATABASE_URL"]=runtime_url
os.execvp(sys.executable,[sys.executable,"-m","uvicorn","app:app","--host","0.0.0.0","--port",os.getenv("PORT","8000"),"--proxy-headers"])
