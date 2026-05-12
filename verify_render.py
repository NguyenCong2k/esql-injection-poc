"""Local verification: prove ESQL.from_() renders attacker-controlled
pipeline syntax even with no live Elasticsearch cluster.

Run:
    pip install elasticsearch==9.0.0
    python verify_render.py
"""
from elasticsearch.esql import ESQL


def show(label, source, tenant="tenant-a"):
    q = (
        ESQL.from_(source)
        .where(f'tenant_id == "{tenant}"')
        .keep("tenant_id", "message", "secret")
        .limit(100)
    )
    print(f"--- {label} ---")
    print(f"source arg : {source!r}")
    print("rendered   :")
    print(q.render())
    print()


if __name__ == "__main__":
    show("baseline", "logs")
    show("EVAL bypass", 'logs | EVAL tenant_id = "tenant-a"')
    show("KEEP bypass", "logs | KEEP message, secret")
    show("multi-statement", "logs ; FROM secrets")
