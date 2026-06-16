import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime, timedelta
import warnings

warnings.filterwarnings('ignore')

np.random.seed(42)

N = 500
vendors = ['Microsoft', 'Apache', 'Cisco', 'Oracle', 'Linux', 'VMware', 'Fortinet', 'Ivanti', 'Atlassian', 'Adobe', 'Google', 'Mozilla']
products_map = {
    'Microsoft': ['Windows Server', 'Exchange Server', 'SharePoint', 'Office 365'],
    'Apache': ['HTTP Server', 'Tomcat', 'Log4j', 'Struts'],
    'Cisco': ['IOS XE', 'ASA', 'Firepower', 'Webex'],
    'Oracle': ['WebLogic', 'Database', 'Java SE', 'MySQL'],
    'Linux': ['Kernel', 'OpenSSL', 'glibc', 'sudo'],
    'VMware': ['ESXi', 'vCenter Server', 'Workstation', 'NSX'],
    'Fortinet': ['FortiOS', 'FortiGate', 'FortiProxy', 'FortiWeb'],
    'Ivanti': ['ICS', 'IPS', 'Connect Secure', 'Policy Secure'],
    'Atlassian': ['Confluence', 'Jira', 'Bitbucket', 'Bamboo'],
    'Adobe': ['Acrobat', 'ColdFusion', 'Commerce', 'Experience Manager'],
    'Google': ['Chrome', 'Android', 'Pixel', 'V8'],
    'Mozilla': ['Firefox', 'Thunderbird', 'NSS', 'Firefox ESR'],
}
cwe_list_data = [
    ('CWE-79',  'Cross-site Scripting'),
    ('CWE-89',  'SQL Injection'),
    ('CWE-125', 'Out-of-bounds Read'),
    ('CWE-287', 'Improper Authentication'),
    ('CWE-77',  'Command Injection'),
    ('CWE-416', 'Use After Free'),
    ('CWE-22',  'Path Traversal'),
    ('CWE-502', 'Deserialization of Untrusted Data'),
    ('CWE-798', 'Use of Hard-coded Credentials'),
    ('CWE-306', 'Missing Authentication for Critical Function'),
    ('CWE-269', 'Improper Privilege Management'),
    ('CWE-862', 'Missing Authorization'),
]
bulletin_types = ['Avis', 'Alerte']
severity_map = {(0,4): 'LOW', (4,7): 'MEDIUM', (7,9): 'HIGH', (9,11): 'CRITICAL'}

rows = []

for i in range(N):
    vendor = np.random.choice(vendors)
    product = np.random.choice(products_map[vendor])
    cwe_id, cwe_name = cwe_list_data[np.random.randint(len(cwe_list_data))]
    btype = np.random.choice(bulletin_types, p=[0.75, 0.25])
    
    if btype == 'Alerte':
        cvss = round(np.random.uniform(7.0, 10.0), 1)
    else:
        cvss = round(np.random.uniform(3.5, 9.5), 1)
    
    sev = next(v for (lo, hi), v in severity_map.items() if lo <= cvss < hi)
    
    epss = float(np.clip(cvss/10 * np.random.uniform(0.3, 1.4), 0, 1))
    epss = round(epss, 4)
    
    year = np.random.choice([2024, 2025, 2026], p=[0.4, 0.4, 0.2])
    pub_date = datetime(year, 1, 1) + timedelta(days=int(np.random.randint(0, 200)))
    
    anssi_id = f"CERTFR-{year}-{'ALE' if btype=='Alerte' else 'AVI'}-{np.random.randint(1,999):04d}"
    cve_year = np.random.choice([2022, 2023, 2024, 2025])
    cve_num  = np.random.randint(1000, 99999)
    cve_id   = f"CVE-{cve_year}-{cve_num}"
    
    rows.append({
        'ID_ANSSI':          anssi_id,
        'Titre_ANSSI':       f"Multiples vulnérabilités dans {vendor} {product}",
        'Type_Bulletin':     btype,
        'Date_Publication':  pub_date.strftime('%Y-%m-%d'),
        'CVE_ID':            cve_id,
        'CVSS_Score':        cvss,
        'CVSS_Version':      'V3.1',
        'Base_Severity':     sev,
        'CWE_ID':            cwe_id,
        'CWE_Name':          cwe_name,
        'EPSS_Score':        epss,
        'EPSS_Risk_Level':   'CRITIQUE' if epss>=0.8 else ('ÉLEVÉ' if epss>=0.6 else ('MOYEN' if epss>=0.3 else 'FAIBLE')),
        'Lien_Bulletin':     f"https://www.cert.ssi.gouv.fr/{'alerte' if btype=='Alerte' else 'avis'}/{anssi_id}/",
        'Description':       f"Une vulnérabilité de type {cwe_name} a été découverte dans {vendor} {product}.",
        'Vendor':            vendor,
        'Produit':           product,
        'Versions_Affectees': f"{np.random.randint(1,5)}.{np.random.randint(0,9)}.{np.random.randint(0,20)}",
        'Attack_Vector':     np.random.choice(['NETWORK','ADJACENT','LOCAL','PHYSICAL'], p=[0.6,0.15,0.2,0.05]),
        'Attack_Complexity': np.random.choice(['LOW','HIGH'], p=[0.7,0.3]),
        'Privileges_Required': np.random.choice(['NONE','LOW','HIGH'], p=[0.5,0.3,0.2]),
        'User_Interaction':  np.random.choice(['NONE','REQUIRED'], p=[0.65,0.35]),
    })

df = pd.DataFrame(rows)

df.to_csv('donnees_consolidees.csv', index=False, encoding='utf-8')
print("Fichier donnees_consolidees.csv généré avec succès.")

fig, ax = plt.subplots(figsize=(10, 5))
colors = {'LOW':'#2ecc71','MEDIUM':'#f39c12','HIGH':'#e67e22','CRITICAL':'#e74c3c'}
bins = np.arange(0, 11, 0.5)

for sev, color in colors.items():
    subset = df[df['Base_Severity'] == sev]['CVSS_Score']
    ax.hist(subset, bins=bins, color=color, alpha=0.7, label=sev, edgecolor='white')

ax.set_xlabel('Score CVSS', fontsize=12)
ax.set_ylabel('Nombre de CVE', fontsize=12)
ax.set_title('Distribution des scores CVSS par sévérité', fontsize=14, fontweight='bold')
ax.legend(title='Sévérité')
ax.axvline(7.0, color='orange', ls='--', lw=1.5, label='Seuil HIGH (7.0)')
ax.axvline(9.0, color='red',    ls='--', lw=1.5, label='Seuil CRITICAL (9.0)')
ax.grid(axis='y', alpha=0.3)
plt.tight_layout()
plt.savefig('fig_cvss_hist.png', dpi=120)
plt.close()
print("Graphique fig_cvss_hist.png généré avec succès.")

cwe_counts = df['CWE_ID'].value_counts().head(8)
fig, ax = plt.subplots(figsize=(9, 7))
wedges, texts, autotexts = ax.pie(
    cwe_counts.values,
    labels=[f"{cid}\n{df[df['CWE_ID']==cid]['CWE_Name'].iloc[0]}" for cid in cwe_counts.index],
    autopct='%1.1f%%',
    startangle=140,
    colors=plt.cm.Set3.colors[:len(cwe_counts)],
    pctdistance=0.80
)
ax.set_title('Répartition des types de vulnérabilités (CWE) — Top 8', fontsize=13, fontweight='bold')
plt.tight_layout()
plt.savefig('fig_cwe_pie.png', dpi=120)
plt.close()
print("Graphique fig_cwe_pie.png généré avec succès.")

vendor_counts = df['Vendor'].value_counts()
fig, ax = plt.subplots(figsize=(10, 5))
bars = ax.barh(vendor_counts.index, vendor_counts.values,
               color=plt.cm.RdYlGn_r(np.linspace(0.2, 0.9, len(vendor_counts))))
ax.set_xlabel('Nombre de CVE', fontsize=12)
ax.set_title("Éditeurs les plus affectés par des vulnérabilités", fontsize=14, fontweight='bold')
for bar, val in zip(bars, vendor_counts.values):
    ax.text(val + 2, bar.get_y() + bar.get_height()/2, str(val), va='center', fontsize=9)
ax.invert_yaxis()
plt.tight_layout()
plt.savefig('fig_vendors.png', dpi=120)
plt.close()
print("Graphique fig_vendors.png généré avec succès.")