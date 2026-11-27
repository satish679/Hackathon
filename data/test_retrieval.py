from agent.retrieval import get_retriever

r = get_retriever()
print(f"Retrieval mode active: {r.mode}\n")

print("=== QUERY 1: Firewall policy push on FW-EDGE-01 (ci_type='firewall') ===")
fw_results = r.search(
    query="FW-EDGE-01 firewall policy push rule reorder RADIUS VPN",
    ci_type="firewall",
    k=5
)
for item in fw_results:
    print(f"  [{item['id']}] ({item['type']} | {item['ci']} | {item['ci_type']} | score={item['score']}) -> {item['summary']}")

print("\n=== QUERY 2: Database DDL / patching on Billing-DB-Cluster (ci_type='database') ===")
db_results = r.search(
    query="Billing-DB-Cluster PostgreSQL DDL table lock OS patching",
    ci_type="database",
    k=5
)
for item in db_results:
    print(f"  [{item['id']}] ({item['type']} | {item['ci']} | {item['ci_type']} | score={item['score']}) -> {item['summary']}")

# Verify strict metadata isolation
assert all(x["ci_type"] == "firewall" for x in fw_results), "Cross-contamination in firewall query!"
assert all(x["ci_type"] == "database" for x in db_results), "Cross-contamination in database query!"
print("\nISOLATION CHECK PASSED: Zero cross-type leakage.")
