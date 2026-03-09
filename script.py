import pandas as pd
import matplotlib.pyplot as plt
import json

# -------- Suricata logs --------

alerts = []

with open("suricata_logs.json", "r") as f:
    logs = json.load(f)

for log in logs:
    if log.get("event_type") == "alert":
        alerts.append({
            "src_ip": log.get("src_ip"),
            "alert": log.get("alert", {}).get("signature"),
            "severity": log.get("alert", {}).get("severity")
        })

df_alerts = pd.DataFrame(alerts)

# -------- Имитация уязвимостей --------

vulnerabilities = [
    {"title": "OpenSSL vulnerability", "cvss": 9.8},
    {"title": "Apache exploit", "cvss": 8.5},
    {"title": "WordPress vulnerability", "cvss": 7.2},
    {"title": "Old SSH version", "cvss": 6.5},
    {"title": "Outdated PHP", "cvss": 5.9}
]

df_vuln = pd.DataFrame(vulnerabilities)

# -------- Анализ --------

for _, row in df_alerts.iterrows():
    if row["severity"] >= 2:
        print(f"Обнаружена угроза: {row['alert']} IP: {row['src_ip']}")
        print(f"Имитация блокировки IP {row['src_ip']}")

# -------- Отчеты --------

df_alerts.to_csv("suricata_alerts.csv", index=False)
df_vuln.to_csv("vulnerabilities_report.csv", index=False)

# -------- График --------

top = df_vuln.sort_values(by="cvss", ascending=False)

plt.figure()
plt.bar(top["title"], top["cvss"])
plt.xticks(rotation=45)
plt.ylabel("CVSS")
plt.title("Vulnerability severity")

plt.tight_layout()
plt.savefig("chart.png")

print("Анализ завершен")