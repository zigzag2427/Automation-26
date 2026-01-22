required_packages = [
    ("pandas", "pandas"),
    ("openpyxl", "openpyxl"),
    ("requests", "requests"),
    ("rapidfuzz", "rapidfuzz"),
    ("playwright", "playwright"),
    ("tqdm", "tqdm"),
    ("colorama", "colorama"),
]



import os
import pandas as pd
import time
import requests
from multiprocessing.pool import ThreadPool
import pandas as pd
from thefuzz import process, fuzz
from playwright.sync_api import sync_playwright
from colorama import Fore, init
import os
import sys
import subprocess
import importlib.util
import time


init(autoreset=True)

def check_and_install(package_name, import_name=None):
    if import_name is None:
        import_name = package_name
    
    if importlib.util.find_spec(import_name) is None:
        print(f"Installing {package_name}...")
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", package_name])
            print(f"Successfully installed {package_name}")
        except subprocess.CalledProcessError as e:
            print(f"Failed to install {package_name}: {e}")
            sys.exit(1)
required_packages = [
    ("tqdm", "tqdm"),
]
# Post installation, import the packages
from tqdm import tqdm
from colorama import Fore, init
init(autoreset=True)

for package, import_name in required_packages:
    check_and_install(package, import_name)
class MITREAttackAutomation:
    def __init__(self, needs_update=False, run_two_files=False, include=[]):
        """
        This function will initialize the class and get the data from the API

        Args:
            needs_update (bool, optional): If True, it will update the data from the API. Defaults to False.
        """
        self.include = {"Windows": False, "macOS": False, "Linux": False, "PRE": False, "Office 365": False, "Office Suite": False, "Network": False,"Identity Provider":False, "ESXi":False, "IaaS": False, "Containers": False, "SaaS": False}
        for item in include:
            if item in self.include:
                self.include[item] = True
        if os.path.exists(
            os.path.join(os.path.dirname(__file__), "INPUT", "color_dropdown.xlsx")
        ):
            self.colors_df = pd.read_excel(
                os.path.join(os.path.dirname(__file__), "INPUT", "color_dropdown.xlsx")
            )
            self.selected_colors = self.colors_df[self.colors_df["COLOR"].notnull()]
            
        if needs_update or not os.path.exists(
            os.path.join(
                os.path.dirname(__file__), "OUTPUT", "all_attack_techniques.xlsx"
            )
        ):
            all_attack_techniques = self.get_all_attack_techniques()
            self.all_attack_techniques_df = pd.json_normalize(all_attack_techniques)
            #filter only PLATFORMS IaaS with True
            
            self.all_attack_techniques_df.to_excel(
                os.path.join(
                    os.path.dirname(__file__), "OUTPUT", "all_attack_techniques.xlsx"
                ),
                index=False,
            )
        else:
            self.all_attack_techniques_df = pd.read_excel(
                os.path.join(
                    os.path.dirname(__file__), "OUTPUT", "all_attack_techniques.xlsx"
                )
            )

        try:
            for file in os.listdir(os.path.join(os.path.dirname(__file__), "OUTPUT")):
                if file != "all_attack_techniques.xlsx":
                    os.remove(os.path.join(os.path.dirname(__file__), "OUTPUT", file))
        except Exception as e:
            print("Error", e)
        if os.path.exists(
            os.path.join(os.path.dirname(__file__), "OUTPUT", "Input_data_1.txt")
        ):
            input_data_txt = open(
                os.path.join(os.path.dirname(__file__), "OUTPUT", "Input_data_1.txt")
            ).read()
            # list of mitre_id only from the input data
            self.input_df = pd.DataFrame(
                input_data_txt.split("\n"), columns=["mitre_id"]
            )
            self.input_df["mitre_id"] = self.input_df["mitre_id"].apply(
                lambda x: x.strip() if pd.notnull(x) else x
            )
            self.input_df = self.input_df.dropna(subset=["mitre_id"])
            self.file_type = "txt"
        elif os.path.exists(
            os.path.join(os.path.dirname(__file__), "INPUT", "Input_data_1.csv")
        ):
            self.input_df = pd.read_csv(
                os.path.join(os.path.dirname(__file__), "INPUT", "Input_data_1.csv")
            )
            self.input_df["mitre_id"] = self.input_df["mitre_id"].apply(
                lambda x: x.strip() if pd.notnull(x) else x
            )
            self.input_df = self.input_df.dropna(subset=["mitre_id"])
            self.file_type = "csv"
        else:
            self.input_df = pd.read_excel(
                os.path.join(os.path.dirname(__file__), "INPUT", "DE_AWS.xlsx")
            )
            self.input_df["mitre_id"] = self.input_df["mitre_id"].apply(
                lambda x: x.strip() if pd.notnull(x) else x
            )
            self.input_df = self.input_df.dropna(subset=["mitre_id"])
            self.file_type = "xlsx"
        
        self.input_df = self.input_df[self.input_df["mitre_id"] != ""]
        self.input_df = self.input_df.drop_duplicates(subset=["mitre_id"])
        self.output_df = self.process_input_data()
        self.explicit_ranges = []
    
    def select_based_occurance(self, number_of_occurences: int = 1, name:str = "") -> str:
        """
        This function will return the color based on the number of occurrences and the ranges defined in self.colors_df.

        Args:
            number_of_occurences (int): Number of occurrences

        Returns:
            str: Color based on the number of occurrences
        """
        # Default color if no match is found
        default_color = "BLUE"

        # Check if colors_df exists and has the required columns
        if not hasattr(self, 'colors_df') or self.colors_df is None:
            return default_color

        if "COLOR" not in self.colors_df.columns or "MIN OCCURANCE" not in self.colors_df.columns or "MAX OCCURANCE" not in self.colors_df.columns:
            return default_color

        # Sort the DataFrame by 'MIN OCCURANCE' to ensure correct implicit max calculation
        colors_df = self.colors_df.sort_values(by='MIN OCCURANCE', ascending=True, na_position='last').reset_index(drop=True)

        # Calculate implicit maximums and create explicit ranges
        if not self.explicit_ranges or self.explicit_ranges == []:
            for i in range(len(colors_df)):
                min_occurance = colors_df.loc[i, 'MIN OCCURANCE']
                max_occurance = colors_df.loc[i, 'MAX OCCURANCE']
                color = colors_df.loc[i, 'COLOR']

                if pd.isnull(max_occurance):
                    if i + 1 < len(colors_df) and pd.notnull(colors_df.loc[i + 1, 'MIN OCCURANCE']):
                        max_occurance = colors_df.loc[i + 1, 'MIN OCCURANCE'] - 1
                    else:
                        max_occurance = float('inf')

                if pd.isnull(min_occurance):
                    min_occurance = float('-inf')  # Use negative infinity if min is null

                self.explicit_ranges.append({
                    "COLOR": color,
                    "MIN OCCURANCE": min_occurance,
                    "MAX OCCURANCE": max_occurance,
                    "FOUND":0,
                    "NUMBER OF OCCURANCE":0
                })

        # Evaluate all ranges and find the best match
        best_match = default_color
        for range_data in self.explicit_ranges:
            min_occurance = range_data["MIN OCCURANCE"] if range_data["MIN OCCURANCE"] != float('-inf') else 0
            max_occurance = range_data["MAX OCCURANCE"] if range_data["MAX OCCURANCE"] != float('inf') else number_of_occurences
            color = range_data["COLOR"]

            if int(min_occurance) <= int(number_of_occurences) <= int(max_occurance):
                best_match = color  # Update best_match with the current color
                range_data["FOUND"] += 1
                range_data["NUMBER OF OCCURANCE"] = max(range_data["NUMBER OF OCCURANCE"], number_of_occurences)
        return best_match

    def color_picker(self, color: str = None) -> str:
        """
        This function will return the color picker element for the given color

        Args:
            color (str): Color name

        Returns:
            str: Color picker element for the given color
        """
        colors = {
            "RED": "rgb(230, 13, 13)",
            "INDIAN RED": "rgb(252, 59, 59)",
            "LIGHT CORAL": "rgb(252, 107, 107)",
            "ROSY BROWN": "rgb(252, 162, 162)",
            "ORANGE": "rgb(230, 85, 13)",
            "SANDY BROWN": "rgb(253, 141, 60)",
            "LIGHT SALMON": "rgb(253, 174, 107)",
            "PEACH PUFF": "rgb(253, 208, 162)",
            "YELLOW": "rgb(230, 214, 13)",
            "BRIGHT YELLOW": "rgb(252, 233, 59)",
            "KHAKI": "rgb(252, 242, 107)",
            "PALE GOLDENROD": "rgb(252, 243, 162)",
            "GREEN": "rgb(49, 163, 84)",
            "LIME GREEN": "rgb(116, 196, 118)",
            "LIGHT GREEN": "rgb(161, 217, 155)",
            "HONEYDEW": "rgb(199, 233, 192)",
            "BLUE": "rgb(49, 130, 189)",
            "CORNFLOWER BLUE": "rgb(107, 174, 214)",
            "SKY BLUE": "rgb(158, 202, 225)",
            "LIGHT SKY BLUE": "rgb(198, 219, 239)",
            "PURPLE": "rgb(117, 107, 177)",
            "MEDIUM PURPLE": "rgb(158, 154, 200)",
            "THISTLE": "rgb(188, 189, 220)",
            "LAVENDER": "rgb(218, 218, 235)",
            "GRAY": "rgb(99, 99, 99)",
            "MEDIUM GRAY": "rgb(150, 150, 150)",
            "SILVER": "rgb(189, 189, 189)",
            "GAINSBORO": "rgb(217, 217, 217)",
        }
        if color:
            return colors.get(color)
        return colors.get("BLUE")

    def get_headers(self):
        """
        This function will return the headers for the API request
        """
        return {
            "accept": "application/json, text/plain, */*",
            "accept-language": "en-US,en;q=0.8",
            "cache-control": "no-cache",
            "origin": "https://mitre-attack.github.io",
            "pragma": "no-cache",
            "priority": "u=1, i",
            "referer": "https://mitre-attack.github.io/",
            "sec-ch-ua": '"Brave";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "cross-site",
            "sec-gpc": "1",
            "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        }

    def do_matching(self, row: dict) -> dict:
        """
        This function will match the mitre_id with the attack techniques and return the matched technique

        Args:
            row (dict): Input row with mitre_id

        Returns:
            dict: Output row with matched technique
        """
        try:
            mitre_id = row.get("mitre_id")
            mitre_id = mitre_id.split(":")[-1].strip()
            mitre_id = mitre_id.lower()
            
            if mitre_id in self.all_attack_techniques_df["name"].tolist():
                row["MATCHED"] = True
                row["SCORE"] = 100
                row.update(
                    self.all_attack_techniques_df[
                        self.all_attack_techniques_df["name"] == mitre_id
                    ].to_dict("records")[0]
                )
            else:
                result = process.extractOne(
                    mitre_id,
                    self.all_attack_techniques_df["name"].tolist(),
                    scorer=fuzz.token_sort_ratio,
                )
                if result:
                    if result[1] >= 100:
                        row["MATCHED"] = True
                        row["SCORE"] = result[1]
                        row.update(
                            self.all_attack_techniques_df[
                                self.all_attack_techniques_df["name"] == result[0]
                            ].to_dict("records")[0]
                        )
                    else:
                        mitre_id = row.get("mitre_id")
                        mitre_id = mitre_id.split(":")[0].strip()
                        result = process.extractOne(
                            mitre_id,
                            self.all_attack_techniques_df["external_id"].tolist(),
                            scorer=fuzz.token_sort_ratio,
                        )
                        if result:
                            if result[1] >= 100:
                                row["MATCHED"] = True
                                row["SCORE"] = result[1]
                                row.update(
                                    self.all_attack_techniques_df[
                                        self.all_attack_techniques_df["external_id"]
                                        == result[0]
                                    ].to_dict("records")[0]
                                )
                            else:
                                mitre_id = row.get("mitre_id")
                                mitre_id = mitre_id.split(":")[0].strip()
                                result = process.extractOne(
                                    mitre_id,
                                    self.all_attack_techniques_df[
                                        "external_id"
                                    ].tolist(),
                                    scorer=fuzz.token_sort_ratio,
                                )
                                if result:
                                    if result[1] >= 100:
                                        row["MATCHED"] = True
                                        row["SCORE"] = result[1]
                                        row.update(
                                            self.all_attack_techniques_df[
                                                self.all_attack_techniques_df[
                                                    "external_id"
                                                ]
                                                == result[0]
                                            ].to_dict("records")[0]
                                        )
                                    else:
                                        row["MATCHED"] = False
                                        row["SCORE"] = 0
                                        row["external_id"] = None
                                else:
                                    row["MATCHED"] = False
                                    row["SCORE"] = 0
                                    row["external_id"] = None
                        else:
                            row["MATCHED"] = False
                            row["SCORE"] = 0
                            row["external_id"] = None
                else:
                    mitre_id = row.get("mitre_id")
                    mitre_id = mitre_id.split(":")[0].strip()
                    result = process.extractOne(
                        mitre_id,
                        self.all_attack_techniques_df["external_id"].tolist(),
                        scorer=fuzz.token_sort_ratio,
                    )
                    if result:
                        if result[1] >= 100:
                            row["MATCHED"] = True
                            row["SCORE"] = result[1]
                            row.update(
                                self.all_attack_techniques_df[
                                    self.all_attack_techniques_df["external_id"]
                                    == result[0]
                                ].to_dict("records")[0]
                            )
                        else:
                            row["MATCHED"] = False
                            row["SCORE"] = 0
                            row["external_id"] = None
                    else:
                        row["MATCHED"] = False
                        row["SCORE"] = 0
                        row["external_id"] = None

            return row
        except Exception as e:
            print
        return None

    def get_all_attack_techniques(self):
        """
        This function will get all the attack techniques from the MITRE ATT&CK API and return the objects

        Returns:
        list: List of all the attack techniques
        """
        headers = self.get_headers()
        while True:
            try:
                response = requests.get(
                    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-16.1.json",
                    headers=headers,
                    timeout=100000,
                )
                if response.status_code == 200:
                    objects: list = response.json().get("objects")
                    results = []
                    for obj in objects:
                        obj["external_id"] = None
                        external_references = obj.get("external_references")
                        if external_references:
                            for external_reference in external_references:
                                if external_reference.get("external_id"):
                                    obj["external_id"] = external_reference.get(
                                        "external_id"
                                    )
                                    break
                        obj["PLATFORMS"] = self.include.copy()
                        #set all values to False
                        obj["PLATFORMS"] = {key: False for key in obj["PLATFORMS"].keys()}
                        platforms = obj.get("x_mitre_platforms")
                        if platforms:
                            for platform in platforms:
                                if platform in obj["PLATFORMS"]:
                                    obj["PLATFORMS"][platform] = True
                        #add only self.include platforms with true
                        if any(
                            obj["PLATFORMS"][key]
                            for key in self.include
                            if self.include[key]
                        ):
                            results.append(obj)
                    return results
            except Exception as e:
                print("Error", e)
                time.sleep(5)
                continue

    def highlight_unmatched(self, s):
        """
        This function will highlight the unmatched mitre_ids with red background for both columns

        Args:
            s (str): Input string

        Returns:
        str: Output string with red background if the mitre_id is not matched
        """
        styles = []
        for col in s.index:
            style = ""
            if col == "mitre_id" and "mitre_id" in self.input_df.columns:
                try:
                    matched_rows = self.output_df[self.output_df["mitre_id"] == s["mitre_id"]]
                    if not matched_rows.empty and matched_rows["MATCHED"].values[0] == False:
                        style = "background-color: red"
                except:
                    pass
            elif col == "mitre_id_2" and "mitre_id_2" in self.input_df.columns:
                try:
                    matched_rows = self.output_df[self.output_df["mitre_id_2"] == s["mitre_id_2"]]
                    if not matched_rows.empty and matched_rows["MATCHED"].values[0] == False:
                        style = "background-color: red"
                except:
                    pass
            styles.append(style)
        return styles

    def process_input_data(self):
        # Only show progress bar, no extra prints
        with ThreadPool(10) as pool:
            results = list(tqdm(pool.imap(self.do_matching, self.input_df.to_dict("records")), total=len(self.input_df), desc=Fore.GREEN+"Matching Techniques", colour="green"))
        df = pd.DataFrame([res for res in results if res is not None])
        os.makedirs(os.path.join(os.path.dirname(__file__), "OUTPUT"), exist_ok=True)
        df.to_excel(
            os.path.join(os.path.dirname(__file__), "OUTPUT", "output_data.xlsx"),
            index=False,
        )
        return df

    def run(self) -> None:
        print(Fore.YELLOW + "Starting browser automation...")
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()
            print(Fore.YELLOW + "Navigating to MITRE ATT&CK Navigator...")
            page.goto("https://mitre-attack.github.io/attack-navigator/", timeout=1000000,wait_until="load")
            page.goto("https://mitre-attack.github.io/attack-navigator/")
            page.get_by_role("button", name="Create New Layer Create a new").wait_for(
                timeout=5000
            )
            page.get_by_role("button", name="Create New Layer Create a new").click()
            page.get_by_role("button", name="Enterprise ATT&CK").wait_for(timeout=5000)
            page.get_by_role("button", name="Enterprise ATT&CK").click()
            page.locator("technique-cell  div").first.wait_for(timeout=500000)
            page.get_by_text("Layer Controls").wait_for(timeout=5000)
            page.get_by_text("Layer Controls").click()
            page.get_by_text("filter_list").wait_for(timeout=5000)
            page.get_by_text("settings", exact=True).wait_for(timeout=5000)
            page.get_by_text("settings", exact=True).click(timeout=5000)
            page.get_by_label("Name", exact=True).clear(timeout=5000)
            page.get_by_label("Name", exact=True).fill("AWS", timeout=5000)
            page.get_by_text("settings", exact=True).wait_for(timeout=5000)
            page.get_by_text("settings", exact=True).click(timeout=5000)
            page.get_by_text("unfold_more").wait_for(timeout=5000)
            page.get_by_text("unfold_more").click(timeout=500000)
            while page.get_by_text("Windows", exact=True).is_visible() == False:
                page.get_by_text("filter_list").click()
                time.sleep(1)
            page.get_by_text("Windows", exact=True).wait_for(timeout=5000)
            if page.get_by_text("Windows", exact=True).is_visible() and not self.include["Windows"]:
                page.get_by_text("Windows", exact=True).click()
            if page.get_by_text("Linux", exact=True).is_visible() and not self.include["Linux"]:
                page.get_by_text("Linux", exact=True).click()
            if page.get_by_text("macOS", exact=True).is_visible() and not self.include["macOS"]:
                page.get_by_text("macOS", exact=True).click()
            if page.get_by_role("list").get_by_text("Network Devices").is_visible() and not self.include["Network"]:
                page.get_by_role("list").get_by_text("Network Devices").click()
            if page.get_by_text("PRE", exact=True).is_visible() and not self.include["PRE"]:
                page.get_by_text("PRE", exact=True).click()
            if page.get_by_text("ESXi", exact=True).is_visible() and not self.include["ESXi"]:
                page.get_by_text("ESXi", exact=True).click()
            if page.get_by_text("Containers", exact=True).is_visible() and not self.include["Containers"]:
                page.get_by_text("Containers", exact=True).click()
            if page.get_by_text("SaaS", exact=True).is_visible() and not self.include["SaaS"]:
                page.get_by_text("SaaS", exact=True).click()
            if page.get_by_text("Office Suite", exact=True).is_visible() and not self.include["Office Suite"]:
                page.get_by_text("Office Suite", exact=True).click()
            if page.get_by_text("Identity Provider", exact=True).is_visible() and not self.include["Identity Provider"]:
                page.get_by_text("Identity Provider", exact=True).click()
            if page.get_by_text("IaaS").is_visible() and not self.include["IaaS"]:
                page.get_by_text("IaaS").click()
            page.get_by_text("filter_list").wait_for(timeout=50000)
            page.get_by_text("filter_list").click()
            page.get_by_text("Technique Controls").dispatch_event("click",timeout=500000)
            while page.locator("technique-cell  div").first.is_visible() == False:
                time.sleep(1)
            page.query_selector_all('[mattooltip="background color"]')[0].wait_for_element_state("stable",timeout=500000)
            #click on technique-cell  div until class="mat-mdc-tooltip-trigger control-row-button dropdown noselect disabled mat-mdc-tooltip-disabled"
            time.sleep(3)
            for index, row in tqdm(self.output_df.iterrows(), total=len(self.output_df), desc=Fore.GREEN+"Processing Techniques", colour="green"):
                if row["MATCHED"]:
                    page.get_by_text(row["name"], exact=True).first.wait_for(
                        timeout=5000
                    )
                    cell = page.get_by_text(row["name"]).all()
                    
                    if len(cell) == 0:
                        continue
                    else:
                        click = False
                        while "disabled" in page.locator('[mattooltip="background color"]').first.get_attribute("class"):
                            cell[0].click(timeout=5000)
                            time.sleep(3)
                            page.get_by_text("format_color_fill").wait_for(timeout=5000)
                            page.get_by_text("format_color_fill").click()
                            click = True
                        else:
                            if not click:
                                cell[0].click(timeout=5000)
                        selected_color = self.select_based_occurance(len(page.get_by_text(row["name"], exact=True).all()), row["name"])
                        if selected_color:
                            selected_color = self.color_picker(selected_color)
                        
                        page.locator(
                            f'[class="colorpicker dropdown-container"] [style="background: {selected_color};"]'
                        ).first.wait_for(timeout=5000)
                        page.locator(
                            f'[class="colorpicker dropdown-container"] [style="background: {selected_color};"]'
                        ).first.click()
                
            while page.get_by_text("file_download").is_visible() == False:
                page.get_by_text("Layer Controls").wait_for(timeout=50000)
                page.get_by_text("Layer Controls").click()
                page.wait_for_timeout(2000)
            while page.get_by_text("camera_alt").is_visible() == False:
                page.get_by_text("file_download").wait_for(timeout=50000)
                page.get_by_text("file_download").click()
                page.wait_for_timeout(2000)
            page.get_by_text("camera_alt").wait_for(timeout=50000)
            page.get_by_text("camera_alt").click()
            
            # page.get_by_text("nightlight_round").wait_for(timeout=5000)
            # page.get_by_text("nightlight_round").click()

            with page.expect_download() as download_info:
                page.locator("#download-buttonvm0").wait_for(timeout=5000)
                try:
                    page.locator("#download-buttonvm0").click(timeout=5000)
                    time.sleep(1)
                    page.locator("#download-buttonvm0").click(timeout=1000)
                except:
                    pass
            download = download_info.value
            download.save_as(
                os.path.join(os.path.dirname(__file__), "OUTPUT", "DE_AWS_Priorities.svg")
            )
        if self.file_type == "xlsx":
            self.input_df = self.input_df.dropna(axis=1, how="all")
            styled_df = self.input_df.style.apply(self.highlight_unmatched, axis=1)
            styled_df.to_excel(
                os.path.join(os.path.dirname(__file__), "INPUT", "DE_AWS.xlsx"),
                index=False,
                engine="openpyxl",
            )
        print(Fore.GREEN + "Automation completed successfully.")
            


if __name__ == "__main__":
    # platforms to include like ["Windows", "macOS", "Linux", "PRE", "Office 365", "Office Suite", "Network", "Identity Provider", "ESXi", "IaaS", "Containers", "SaaS"]
    automation = MITREAttackAutomation(needs_update=False, include=["IaaS", "Containers", "SaaS"])
    
    automation.run()
