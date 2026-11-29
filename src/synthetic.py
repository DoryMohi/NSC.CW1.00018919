import random
from datetime import datetime, timedelta

ORGS = ["Example Bank Alpha", "Example Bank Beta", "Example Payments Ltd",
        "Sample Credit Union", "Demo Insurance Co"]
TLP_LEVELS = ["CLEAR", "GREEN", "AMBER", "RED"]
SEVERITIES = ["low", "medium", "high", "critical"]
NOTES = [
    "Customers received a fake login page by SMS (fictional).",
    "Suspicious outbound traffic to an unknown host (fictional).",
    "Phishing email impersonating the help desk (fictional).",
    "Malware sample found on a test workstation (fictional).",
    "Repeated failed logins from one address (fictional).",
]


# Makes one fake indicator: an IP address, a domain name or a hash. The IPs and domains use ranges
# reserved for documentation and testing, so they never point to real systems.
def _indicator(rng):
    kind = rng.choice(["ip", "domain", "sha256"])
    if kind == "ip":
        net = rng.choice(["192.0.2", "198.51.100", "203.0.113"])  # reserved for documentation
        return "ip:%s.%d" % (net, rng.randint(1, 254))
    if kind == "domain":
        return "domain:login-%d.example.test" % rng.randint(1000, 9999)  # reserved test names
    return "sha256:%064x" % rng.getrandbits(256)


# Makes "count" fictional incident records. The same seed always gives the same records,
# so the tests and the sample data can be repeated.
def generate_records(count, seed=2026):
    # random.Random is fine here: it only makes FAKE data, and a fixed seed
    # makes the data reproducible. It is never used for keys or nonces.
    rng = random.Random(seed)
    start = datetime(2026, 1, 1)
    records = []
    for record_id in range(1, count + 1):
        when = start + timedelta(minutes=rng.randint(0, 60 * 24 * 300))
        records.append({
            "record_id": record_id,
            "reported_at": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tlp_level": rng.choice(TLP_LEVELS),
            "severity": rng.choice(SEVERITIES),
            "reporting_org": rng.choice(ORGS),
            "indicator_value": _indicator(rng),
            "analyst_notes": rng.choice(NOTES),
        })
    return records