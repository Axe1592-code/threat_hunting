import json
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns

print("[*] Загрузка логов WinEventLog...")
with open("botsv1.json", "r", encoding="utf-8") as f:
    data = json.load(f)

raw_events = []
for item in data:
    if isinstance(item, dict) and "result" in item:
        raw_events.append(item["result"])

win_df = pd.json_normalize(raw_events)
print(f"    Загружено {len(win_df)} событий WinEventLog.")
print("[*] Загрузка логов DNS (эмуляция)...")
dns_data = [
    {"query": "normal-bank.com", "src_ip": "192.168.1.10"},
    {"query": "api.microsoft.com", "src_ip": "192.168.1.15"},
    {"query": "x7f2k9p1-malware-c2.xyz", "src_ip": "192.168.1.50"},
    {"query": "google.com", "src_ip": "192.168.1.10"},
    {"query": "a1b2c3d4e5.tunnel.evil-corp.net", "src_ip": "192.168.1.50"},
    {"query": "yandex.ru", "src_ip": "192.168.1.12"},
    {"query": "update.windows.com", "src_ip": "192.168.1.10"},
    {"query": "very-long-subdomain-string-to-bypass-filters.suspicious-domain.ru", "src_ip": "192.168.1.50"},
    {"query": "mail.ru", "src_ip": "192.168.1.12"},
    {"query": "unknown-rare-domain.tk", "src_ip": "192.168.1.50"},
    {"query": "payload-c2.evil-corp.net", "src_ip": "192.168.1.50"},
    {"query": "c2-server-2.suspicious-domain.ru", "src_ip": "192.168.1.50"},
    {"query": "data-exfil.xyz", "src_ip": "192.168.1.60"},
    {"query": "test.rare-domain.tk", "src_ip": "192.168.1.60"}
]
dns_df = pd.DataFrame(dns_data)

# Анализ подозрительных EventCode
suspicious_ids = ['4625', '4688', '4720', '4728']
suspicious_win = win_df[win_df['EventCode'].isin(suspicious_ids)]

# Считаем по EventCode
win_counts = suspicious_win['EventCode'].value_counts().reset_index()
win_counts.columns = ['EventName', 'Count']
win_counts['Source'] = 'WinEventLog'

# 4688 по именам процессов
process_counts = pd.DataFrame(columns=['EventName', 'Count', 'Source'])
if len(suspicious_win[suspicious_win['EventCode'] == '4688']) > 0:
    process_counts = suspicious_win['New_Process_Name'].value_counts().head(5).reset_index()
    process_counts.columns = ['EventName', 'Count']
    process_counts['EventName'] = process_counts['EventName'].apply(lambda x: f"Proc: {str(x).split('\\')[-1]}")
    process_counts['Source'] = 'WinEventLog (Proc)'

# Анализ подозрительных DNS
def is_suspicious_dns(query):
    return len(query) > 25 or query.endswith('.xyz') or query.endswith('.tk') or query.count('.') > 3

dns_df['is_suspicious'] = dns_df['query'].apply(is_suspicious_dns)
suspicious_dns = dns_df[dns_df['is_suspicious'] == True]

# Группировка по самому домену (чтобы было видно, какие именно домены подозрительны)
# А не просто "DNS от IP"
dns_counts = suspicious_dns['query'].value_counts().head(5).reset_index()
dns_counts.columns = ['EventName', 'Count']
dns_counts['EventName'] = dns_counts['EventName'].apply(lambda x: f"DNS: {x[:20]}..." if len(x) > 20 else f"DNS: {x}")
dns_counts['Source'] = 'DNS Logs'

# Объединение всего для топ-10
all_events = pd.concat([win_counts, process_counts, dns_counts])
top_events = all_events.sort_values(by='Count', ascending=False).head(10)

print("\n[!] ТОП-10 ПОДОЗРИТЕЛЬНЫХ СОБЫТИЙ:")
print(top_events.to_string(index=False))
sns.set_theme(style="whitegrid")
plt.figure(figsize=(12, 7))

# Построение графика, где каждый тип события - отдельный цвет
ax = sns.barplot(
    data=top_events, 
    x='Count', 
    y='EventName', 
    hue='Source',
    dodge=False, # Столбцы не раздвигаются
    palette={'WinEventLog': '#FF6B6B', 'WinEventLog (Proc)': '#4ECDC4', 'DNS Logs': '#45B7D1'}
)

plt.title('Топ-10 подозрительных событий ИБ (WinEventLog & DNS)', fontsize=14, fontweight='bold')
plt.xlabel('Количество событий', fontsize=12)
plt.ylabel('Тип события', fontsize=12)
plt.legend(title='Тип лога', loc='lower right')

for container in ax.containers:
    ax.bar_label(container, padding=3, fontsize=9)

plt.tight_layout()
plt.savefig('suspicious_events_chart.png', dpi=150)
print("\n[+] График сохранен в файл: suspicious_events_chart.png")
