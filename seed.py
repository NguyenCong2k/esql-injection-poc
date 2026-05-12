"""Seed two tenants into a shared logs index.

Simulates a multi-tenant SaaS where:
  - tenant-a is the attacker (legitimate low-privilege user)
  - tenant-victim has sensitive data the attacker must NOT read
"""
import os
import time

from elasticsearch import Elasticsearch

ES_URL = os.environ.get("ES_URL", "http://localhost:9200")

es = Elasticsearch(ES_URL, request_timeout=30)

for _ in range(60):
    try:
        if es.ping():
            break
    except Exception:
        pass
    time.sleep(2)
else:
    raise SystemExit("Elasticsearch not reachable")

if es.indices.exists(index="logs"):
    es.indices.delete(index="logs")

es.indices.create(
    index="logs",
    mappings={
        "properties": {
            "tenant_id": {"type": "keyword"},
            "message": {"type": "text"},
            "secret": {"type": "keyword"},
        }
    },
)

docs = [
    {"tenant_id": "tenant-a", "message": "public hello from tenant-a", "secret": "none"},
    {"tenant_id": "tenant-a", "message": "tenant-a activity", "secret": "none"},
    {"tenant_id": "tenant-victim", "message": "VICTIM PII row 1", "secret": "SSN-111-22-3333"},
    {"tenant_id": "tenant-victim", "message": "VICTIM PII row 2", "secret": "CC-4111-1111-1111-1111"},
    {"tenant_id": "tenant-victim", "message": "VICTIM PII row 3", "secret": "API-KEY-sk-live-xxx"},
]

for d in docs:
    es.index(index="logs", document=d, refresh="true")

print("Seeded:", es.count(index="logs")["count"], "docs")
