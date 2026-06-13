import marimo

__generated_with = "0.23.3"
app = marimo.App()


@app.cell
def _():
    import feedparser
    import requests
    import re
    import nvdlib
    from bs4 import BeautifulSoup

    return BeautifulSoup, feedparser, nvdlib, re, requests


@app.cell
def _(feedparser):
    url = "https://cert.ssi.gouv.fr/avis/feed/"
    feed = feedparser.parse(url)

    for entry in feed.entries:
        print("Title:", entry.title)
        print("Link:", entry.link)
        print("Published:", entry.published)
        print("Summary:", entry.summary)
        print("\n")
    return


@app.cell
def _(requests):
    bull_url = "https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0692/json/"

    reponse = requests.get(bull_url)
    data = reponse.json()
    print(data)
    return (data,)


@app.cell
def _(data, re):
    ref_cves = list(data['cves'])

    cve_pattern = r'CVE-\d{4}-\d{4,7}'
    cve_list = re.findall(cve_pattern, str(ref_cves))

    print(cve_list)
    return (cve_list,)


@app.cell
def _(cve_list, nvdlib):
    r = nvdlib.searchCVE(cveId=cve_list[0])
    print(r)
    return (r,)


@app.cell
def _(r, requests):
    oneCVE = r[0]
    cve_id = oneCVE.id
    print(cve_id)
    cvss_score = oneCVE.v31score
    print(cvss_score)
    cwe = oneCVE.cwe[0].value
    print(cwe)

    epss_data = requests.get(f"https://api.first.org/data/v1/epss?cve={cve_id}").json().get('data', [])
    epss_score = epss_data[0]['epss'] if epss_data else None
    print(epss_score)
    return (cwe,)


@app.cell
def _(BeautifulSoup, requests):
    def fetch_cwe_details(cwe_id: str) -> dict:
        # cwe_id = "CWE-125" -> "125"
        num = cwe_id.split('-')[1]
        url = f"https://cwe.mitre.org/data/definitions/{num}.html"
        resp = requests.get(url, timeout=5)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "html.parser")

        # Exemple simple : le titre est dans <h2> ou <h3> avec le nom
        name_el = soup.find("h2")
        name = name_el.get_text(strip=True) if name_el else None

        # Exemple simple : description dans un bloc <div id="oc_125"> ou similaire
        desc_el = soup.find("div", {"id": f"oc_{num}"})
        description = desc_el.get_text(" ", strip=True) if desc_el else None

        return {
            "cwe_id": cwe_id,
            "name": name,
            "description": description,
        }

    return (fetch_cwe_details,)


@app.cell
def _(cwe, fetch_cwe_details):
    print(fetch_cwe_details(cwe))
    return


if __name__ == "__main__":
    app.run()
