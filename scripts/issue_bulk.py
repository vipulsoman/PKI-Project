import os, json, time, urllib.request, urllib.error, concurrent.futures

VAULT_ADDR = os.environ.get("VAULT_ADDR", "http://vault:8200")
VAULT_TOKEN = os.environ["VAULT_TOKEN"]
ROLE = "demo-services"
COUNT = int(os.environ.get("CERT_COUNT", "500"))
CONCURRENCY = int(os.environ.get("CONCURRENCY", "10"))


def issue_one(i):
    url = f"{VAULT_ADDR}/v1/pki_int/issue/{ROLE}"
    payload = json.dumps({"common_name": f"bulk-{i}.lab.internal", "ttl": "1h"}).encode()
    req = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"X-Vault-Token": VAULT_TOKEN, "Content-Type": "application/json"},
    )
    start = time.time()
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = json.loads(resp.read())
            serial = body["data"]["serial_number"]
            return (i, True, time.time() - start, serial, None)
    except urllib.error.HTTPError as e:
        return (i, False, time.time() - start, None, f"HTTP {e.code}: {e.read().decode()[:200]}")
    except Exception as e:
        return (i, False, time.time() - start, None, str(e))


def main():
    results = []
    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
        for r in pool.map(issue_one, range(COUNT)):
            results.append(r)
    total_time = time.time() - t0

    successes = [r for r in results if r[1]]
    failures = [r for r in results if not r[1]]
    latencies = sorted(r[2] for r in successes)

    print(f"Issued: {len(successes)}/{COUNT} succeeded, {len(failures)} failed")
    if total_time > 0 and successes:
        print(f"Total wall time: {total_time:.2f}s -> {len(successes) / total_time:.1f} certs/sec")
    if latencies:
        p50 = latencies[len(latencies) // 2]
        p95 = latencies[int(len(latencies) * 0.95)]
        p99 = latencies[min(int(len(latencies) * 0.99), len(latencies) - 1)]
        print(f"Latency: p50={p50*1000:.0f}ms  p95={p95*1000:.0f}ms  p99={p99*1000:.0f}ms")

    if failures:
        print("\nSample failures:")
        for r in failures[:5]:
            print(f"  #{r[0]}: {r[4]}")


if __name__ == "__main__":
    main()