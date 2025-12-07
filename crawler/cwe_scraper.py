import requests
from bs4 import BeautifulSoup
import pandas as pd
import json
import re
import os
from datetime import datetime


# extract CWE ID and Name

def extract_cwe_title(soup):
    try:
        title_tag = soup.title
        if not title_tag:
            return {"CWE_ID": "Not found", "CWE_Name": "Not found"}

        title_text = title_tag.get_text(separator=" ", strip=True)
        title_text = re.sub(r"\(.*\)$", "", title_text).strip()
        title_text = re.sub(r"^(CWE\s*-\s*)*CWE\s*-\s*", "CWE-", title_text, flags=re.IGNORECASE)

        if ":" in title_text:
            cwe_id, cwe_name = title_text.split(":", 1)
            return {"CWE_ID": cwe_id.strip(), "CWE_Name": cwe_name.strip()}
        else:
            return {"CWE_ID": title_text.strip(), "CWE_Name": ""}
    except Exception as e:
        print(f"Error extracting CWE title: {e}")
        return {"CWE_ID": "Error", "CWE_Name": "Error"}


# extract Description

def extract_description(soup):
    try:
        description_data = {}

        def clean_text(div, section_name):
            if not div:
                return f"{section_name} not found"
            for header in div.find_all(["h1", "h2", "h3", "h4", "strong", "b"]):
                header.extract()
            text = div.get_text(separator=" ", strip=True)
            text = re.sub(r"\s+", " ", text)
            pattern = rf"^{section_name}\s*"
            text = re.sub(pattern, "", text, flags=re.IGNORECASE)
            return text.strip()

        desc_div = soup.find("div", id="Description")
        description_data["Description"] = clean_text(desc_div, "Description")

        extended_div = soup.find("div", id="Extended_Description")
        description_data["Extended_Description"] = clean_text(extended_div, "Extended Description")

        return description_data

    except Exception as e:
        print(f"Error extracting description: {e}")
        return {
            "Description": "Error extracting description",
            "Extended_Description": "Error extracting extended description"
        }


# extract Potential Mitigations

def extract_potential_mitigations(soup):
    try:
        table = soup.select_one("div#Potential_Mitigations table#Detail")
        if not table:
            return {"No mitigations found": "No table found"}

        mitigations = {}
        rows = table.find_all("tr")[1:]
        for row in rows:
            cols = row.find_all("td")
            if len(cols) >= 2:
                phase = cols[0].get_text(separator=" ", strip=True)
                mitigation_text = cols[1].get_text(separator=" ", strip=True)
                if phase and mitigation_text:
                    mitigations[phase] = mitigation_text

        return mitigations if mitigations else {"No mitigations found": "Table is empty"}

    except Exception as e:
        print(f"Error extracting potential mitigations: {e}")
        return {"Error": str(e)}
        

# extract Demonstrative Examples (RAW HTML)
def extract_demonstrative_examples(soup):
    """
    Extract the Demonstrative Examples section as raw HTML.
    Returns a string with the HTML content, or a message if not found.
    """
    examples_section = soup.find('div', id='Demonstrative_Examples')
    if not examples_section:
        return "No demonstrative examples available"

    # Return the raw HTML string as-is
    return str(examples_section)

       


def scrape_cwe_page(url):
    try:
        headers = {'User-Agent': 'Mozilla/5.0'}
        response = requests.get(url, headers=headers)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, 'html.parser')

        title_data = extract_cwe_title(soup)

        data = {
            'CWE_ID': title_data.get('CWE_ID', ''),
            'CWE_Name': title_data.get('CWE_Name', ''),
            'Description': extract_description(soup),
            'Potential Mitigations': extract_potential_mitigations(soup),
            'Demonstrative Examples': extract_demonstrative_examples(soup)
        }
        return data

    except Exception as e:
        print(f"Error scraping page: {e}")
        return None



def save_to_csv(data, filename='data.csv'):
    try:
        row = {
            'CWE_ID': data.get('CWE_ID', ''),
            'CWE_Name': data.get('CWE_Name', ''),
            'Description': json.dumps(data['Description'], ensure_ascii=False, indent=2),
            'Potential Mitigations': json.dumps(data['Potential Mitigations'], ensure_ascii=False, indent=2),
            'Demonstrative Examples': json.dumps(data['Demonstrative Examples'], ensure_ascii=False, indent=2),
            'Timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

        df_new = pd.DataFrame([row])

        if not os.path.isfile(filename):
            df_new.to_csv(filename, index=False, encoding='utf-8-sig')
            print(f"File created: {filename}")
        else:
            df_existing = pd.read_csv(filename)
            df_combined = pd.concat([df_existing, df_new], ignore_index=True)
            df_combined.to_csv(filename, index=False, encoding='utf-8-sig')
            print(f"Appended new entry to: {filename}")

        return True

    except Exception as e:
        print(f"Error saving/appending to CSV: {e}")
        return False



def main():
    # Read comma-separated CWE IDs from val.txt
    with open('val.txt', 'r') as f:
        cwe_ids = [cwe.strip() for cwe in f.read().strip().split(',')]

    all_data = []

    for cwe_id in cwe_ids:
        url = f"https://cwe.mitre.org/data/definitions/{cwe_id}.html"
        print(f"Scraping CWE page: {url}")

        data = scrape_cwe_page(url)
        if data:
            all_data.append(data)
            print(f"Extracted CWE {cwe_id}: {data['CWE_Name']}")
        else:
            print(f"Failed to scrape CWE {cwe_id}")

    for entry in all_data:
        if save_to_csv(entry):
            print(f"CWE {entry['CWE_ID']} saved successfully.")
        else:
            print(f"Error saving CWE {entry['CWE_ID']} to CSV.")

    print("Scraping completed for all CWE IDs.")

if __name__ == "__main__":
    main()
