import os
import sys
import subprocess
import importlib.util
import time
import json
import re


# --- Auto-Installation of Dependencies ---
def check_and_install(package_name, import_name=None):
    if import_name is None:
        import_name = package_name

    if importlib.util.find_spec(import_name) is None:
        print(f"Installing {package_name}...")
        try:
            subprocess.check_call(
                [sys.executable, "-m", "pip", "install", package_name]
            )
            print(f"Successfully installed {package_name}")
        except subprocess.CalledProcessError as e:
            print(f"Failed to install {package_name}: {e}")
            sys.exit(1)


# List of required packages
required_packages = [
    ("pandas", "pandas"),
    ("openpyxl", "openpyxl"),
    ("requests", "requests"),
    ("rapidfuzz", "rapidfuzz"),
    ("playwright", "playwright"),
    ("tqdm", "tqdm"),
    ("colorama", "colorama"),
]

for package, import_name in required_packages:
    check_and_install(package, import_name)
from tqdm import tqdm
from colorama import Fore, init

init(autoreset=True)

# --- Post-Install Import ---
import pandas as pd
import requests
from rapidfuzz import process, fuzz
from playwright.sync_api import sync_playwright
from multiprocessing.pool import ThreadPool
import ast

# Ensure Playwright browsers are installed
try:
    # Just a quick check to see if we can launch a browser
    with sync_playwright() as p:
        try:
            p.chromium.launch()
        except Exception:
            print("Installing Playwright browsers...")
            subprocess.check_call(
                [sys.executable, "-m", "playwright", "install", "chromium"]
            )
except Exception as e:
    print(f"Error checking Playwright browsers: {e}")


def rgb_to_hex(rgb_str):
    """
    Converts 'rgb(230, 13, 13)' to '#E60D0D'
    """
    if not isinstance(rgb_str, str):
        return "#4982BD"  # Default Blue

    nums = re.findall(r"\d+", rgb_str)
    if len(nums) >= 3:
        return "#{:02x}{:02x}{:02x}".format(int(nums[0]), int(nums[1]), int(nums[2]))
    return "#4982BD"  # Default Blue


class MITREAttackAutomationOptimized:
    def __init__(
        self,
        hide_disabled=False,
        needs_update=False,
        include=[],
        showAggregateScores=True,
    ):
        """
        Initialize the automation class with optimized data structures.
        """
        self.include = {
            "Windows": False,
            "macOS": False,
            "Linux": False,
            "PRE": False,
            "Office 365": False,
            "Office Suite": False,
            "Network": False,
            "Identity Provider": False,
            "ESXi": False,
            "IaaS": False,
            "Containers": False,
            "SaaS": False,
        }
        self.hide_disabled = hide_disabled
        self.showAggregateScores = showAggregateScores
        # Merge includes
        for item in include:
            if item in self.include:
                self.include[item] = True

        # Load Colors for both columns
        self.colors_df = None
        self.colors_df_2 = None
        color_file = os.path.join(
            os.path.dirname(__file__), "INPUT", "color_dropdown.xlsx"
        )
        color_file_2 = os.path.join(
            os.path.dirname(__file__), "INPUT", "color_dropdown_2.xlsx"
        )
        if os.path.exists(color_file):
            self.colors_df = pd.read_excel(color_file)
        if os.path.exists(color_file_2):
            self.colors_df_2 = pd.read_excel(color_file_2)

        # Output directory setup
        self.output_dir = os.path.join(os.path.dirname(__file__), "OUTPUT")
        os.makedirs(self.output_dir, exist_ok=True)

        # Load Attack Techniques
        techniques_file = os.path.join(self.output_dir, "all_attack_techniques.xlsx")

        if needs_update or not os.path.exists(techniques_file):
            print("Fetching standard MITRE ATT&CK data from API...")
            all_attack_techniques = self.get_all_attack_techniques()
            self.all_attack_techniques_df = pd.json_normalize(all_attack_techniques)
            self.all_attack_techniques_df.to_excel(techniques_file, index=False)
        else:
            print("Loading cached MITRE ATT&CK data...")
            self.all_attack_techniques_df = pd.read_excel(techniques_file)

        # --- OPTIMIZATION 1: Create Lookup Dictionaries ---
        # This allows O(1) matching instead of repeated dataframe filtering
        print("Optimizing data structures...")
        self.techniques_by_name = {}
        self.techniques_by_id = {}

        # Pre-process dataframe into dicts for speed
        records = self.all_attack_techniques_df.to_dict("records")
        for record in records:
            if isinstance(record.get("name"), str):
                self.techniques_by_name[record["name"].lower()] = record
            if isinstance(record.get("external_id"), str):
                self.techniques_by_id[record["external_id"]] = record

        self.all_names = list(self.techniques_by_name.keys())
        self.all_ids = list(self.techniques_by_id.keys())

        # Cleanup old output files
        try:
            for file in os.listdir(self.output_dir):
                if file != "all_attack_techniques.xlsx":
                    os.remove(os.path.join(self.output_dir, file))
        except Exception as e:
            print(f"Warning during cleanup: {e}")

        # Load Input Data
        self.load_input_data()

        self.explicit_ranges = []
        self.explicit_ranges_2 = []
        self.output_df = self.process_input_data()

    def load_input_data(self):
        """Determines the input file and loads it."""
        input_dir = os.path.join(os.path.dirname(__file__), "INPUT")
        # Check TXT
        txt_path = os.path.join(
            self.output_dir, "Input_data_1.txt"
        )  # Checking OUTPUT/txt based on original script
        csv_path = os.path.join(input_dir, "Input_data_1.csv")
        xlsx_path = os.path.join(input_dir, "DE_AWS.xlsx")

        if os.path.exists(txt_path):
            print("Reading from txt file")
            self.file_type = "txt"
            with open(txt_path, "r") as f:
                content = f.read()
            self.input_df = pd.DataFrame(content.split("\n"), columns=["mitre_id"])
        elif os.path.exists(csv_path):
            print("Reading from csv file")
            self.file_type = "csv"
            self.input_df = pd.read_csv(csv_path)
        else:
            print("Reading from xlsx file")
            self.file_type = "xlsx"
            self.input_df = pd.read_excel(xlsx_path)

        # Standardize input df for both columns
        if "mitre_id" in self.input_df.columns:
            self.input_df["mitre_id"] = (
                self.input_df["mitre_id"].astype(str).str.strip()
            )
        if "mitre_id_2" in self.input_df.columns:
            self.input_df["mitre_id_2"] = (
                self.input_df["mitre_id_2"].astype(str).str.strip()
            )

        # Clean data
        if "mitre_id" in self.input_df.columns or "mitre_id_2" in self.input_df.columns:
            # Keep rows with at least one valid mitre_id
            valid_cols = [
                col
                for col in ["mitre_id", "mitre_id_2"]
                if col in self.input_df.columns
            ]
            self.input_df = self.input_df.dropna(subset=valid_cols, how="all")
        else:
            print("Error: Neither 'mitre_id' nor 'mitre_id_2' column found.")
            self.input_df = pd.DataFrame(columns=["mitre_id"])

    def get_all_attack_techniques(self):
        """
        This function will get all the attack techniques from the MITRE ATT&CK API and return the objects

        Returns:
        list: List of all the attack techniques
        """
        headers = {
            "accept": "application/json, text/plain, */*",
            "accept-language": "en-US,en;q=0.9",
            "origin": "https://mitre-attack.github.io",
            "priority": "u=1, i",
            "referer": "https://mitre-attack.github.io/",
            "sec-ch-ua": '"Not(A:Brand";v="8", "Chromium";v="144", "Brave";v="144"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "cross-site",
            "sec-gpc": "1",
            "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36",
        }
        while True:
            try:
                response = requests.get(
                    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-18.1.json",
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
                        # set all values to False
                        obj["PLATFORMS"] = {
                            key: False for key in obj["PLATFORMS"].keys()
                        }
                        platforms = obj.get("x_mitre_platforms")
                        if platforms:
                            for platform in platforms:
                                if platform in obj["PLATFORMS"]:
                                    obj["PLATFORMS"][platform] = True
                        # add only self.include platforms with true is in the obj["PLATFORMS"]
                        if any(
                            self.include[key]
                            for key in obj["PLATFORMS"]
                            if self.include[key] and obj["PLATFORMS"][key]
                        ):

                            results.append(obj)
                    return results
            except Exception as e:
                print("Error", e)
                time.sleep(5)
                continue

    def do_matching(self, row: dict) -> dict:
        """
        Optimized matching using dictionaries and rapidfuzz.
        """
        mitre_id_raw = row.get("mitre_id", "")
        if not mitre_id_raw:
            return None

        # 1. Direct Match (Name)
        # Handle cases like "T1234: Technique Name" -> extract "Technique Name"
        potential_name = mitre_id_raw.split(":")[-1].strip().lower()

        if potential_name in self.techniques_by_name:
            match = self.techniques_by_name[potential_name]
            row.update(match)
            row["MATCHED"] = True
            row["SCORE"] = 100
            return row

        # 2. Fuzzy Match (Name) - Using rapidfuzz
        # process.extractOne returns (match, score, index)
        match_result = process.extractOne(
            potential_name, self.all_names, scorer=fuzz.token_sort_ratio
        )

        if match_result and match_result[1] >= 100:
            match_name = match_result[0]
            match = self.techniques_by_name[match_name]
            row.update(match)
            row["MATCHED"] = True
            row["SCORE"] = match_result[1]
            return row

        # 3. Direct Match (ID)
        potential_id = mitre_id_raw.split(":")[0].strip()
        if potential_id in self.techniques_by_id:
            match = self.techniques_by_id[potential_id]
            row.update(match)
            row["MATCHED"] = True
            row["SCORE"] = 100
            return row

        # 4. Fuzzy Match (ID)
        match_result_id = process.extractOne(
            potential_id, self.all_ids, scorer=fuzz.token_sort_ratio
        )
        if match_result_id and match_result_id[1] >= 100:
            match_id = match_result_id[0]
            match = self.techniques_by_id[match_id]
            row.update(match)
            row["MATCHED"] = True
            row["SCORE"] = match_result_id[1]
            return row

        # No match found
        row["MATCHED"] = False
        row["SCORE"] = 0
        row["external_id"] = None
        return row

    def process_input_data(self):
        print(Fore.CYAN + "Processing both mitre_id columns...")

        # Process mitre_id column
        results_1 = []
        if "mitre_id" in self.input_df.columns:
            valid_rows_1 = self.input_df[
                self.input_df["mitre_id"].notna() & (self.input_df["mitre_id"] != "")
            ]
            with ThreadPool(10) as pool:
                results_1 = list(
                    tqdm(
                        pool.imap(self.do_matching, valid_rows_1.to_dict("records")),
                        total=len(valid_rows_1),
                        desc=Fore.GREEN + "Matching mitre_id",
                        colour="green",
                    )
                )

        # Process mitre_id_2 column
        results_2 = []
        if "mitre_id_2" in self.input_df.columns:
            valid_rows_2 = self.input_df[
                self.input_df["mitre_id_2"].notna()
                & (self.input_df["mitre_id_2"] != "")
            ]
            # Temporarily rename column for processing
            temp_df = valid_rows_2.copy()
            temp_df["mitre_id"] = temp_df["mitre_id_2"]
            with ThreadPool(10) as pool:
                results_2 = list(
                    tqdm(
                        pool.imap(self.do_matching_2, temp_df.to_dict("records")),
                        total=len(temp_df),
                        desc=Fore.BLUE + "Matching mitre_id_2",
                        colour="blue",
                    )
                )

        # Treat both columns separately - add each as separate rows
        all_results = []

        # Add results from mitre_id column
        for res in results_1:
            if (
                res
                or res.get("mitre_id") != ""
                or res.get("mitre_id") is not None
                or res.get("mitre_id") != "nan"
            ):
                # Remove mitre_id columns, keep only source_column
                res.pop("mitre_id_2", None)
                res["source_column"] = "mitre_id"

                all_results.append(res)

        # Add results from mitre_id_2 column
        for res in results_2:
            if (
                res
                or res.get("mitre_id_2") != ""
                or res.get("mitre_id_2") is not None
                or res.get("metre_id_2") != "nan"
            ):
                # Remove mitre_id columns, keep only source_column
                res["mitre_id"] = res.pop("mitre_id_2", None)
                res["source_column"] = "mitre_id_2"
                all_results.append(res)

        df = pd.DataFrame(all_results)
        output_file = os.path.join(self.output_dir, "output_data.xlsx")
        df.to_excel(output_file, index=False)
        return df

    def do_matching_2(self, row: dict) -> dict:
        """Matching for mitre_id_2 column using colors_df_2"""
        result = self.do_matching(row)
        if result:
            result["color_source"] = "mitre_id_2"
        return result

    def select_based_occurance(self, number_of_occurences: int = 1) -> str:
        """Determines color based on occurrence count ranges."""
        default_color = "BLUE"
        if self.colors_df is None:
            return default_color

        # Robust column check
        if "COLOR" not in self.colors_df.columns:
            return default_color

        # Strip column names just in case
        self.colors_df.columns = self.colors_df.columns.str.strip()

        if not self.explicit_ranges:
            # Sort descending by MIN to prioritise higher thresholds (e.g. 6+ checked before 3+)
            # This allows "Unlimited" max ranges (NaN) to work correctly without manual capping
            colors_sorted = self.colors_df.sort_values(
                by="MIN OCCURANCE", ascending=False, na_position="last"
            ).reset_index(drop=True)

            for i in range(len(colors_sorted)):
                row = colors_sorted.iloc[i]
                min_occ = row["MIN OCCURANCE"]
                max_occ = row["MAX OCCURANCE"]

                # Parse Min
                try:
                    if pd.isnull(min_occ) or str(min_occ).strip() == "":
                        min_occ = float("-inf")
                    else:
                        min_occ = float(min_occ)
                except:
                    min_occ = float("-inf")

                # Parse Max (Unlimited if not set)
                try:
                    if pd.isnull(max_occ) or str(max_occ).strip() == "":
                        max_occ = float("inf")
                    else:
                        max_occ = float(max_occ)
                except:
                    max_occ = float("inf")

                self.explicit_ranges.append(
                    {"COLOR": row["COLOR"], "MIN": min_occ, "MAX": max_occ}
                )

        # Match first finding because we sorted descending (Specific/Higher -> General/Lower)
        for rng in self.explicit_ranges:
            if rng["MIN"] <= number_of_occurences <= rng["MAX"]:
                return rng["COLOR"]

        return default_color

    def select_based_occurance_2(self, number_of_occurences: int = 1) -> str:
        """Color selection for mitre_id_2 using colors_df_2"""
        if self.colors_df_2 is None:
            return "BLUE"

        if not self.explicit_ranges_2:
            colors_sorted = self.colors_df_2.sort_values(
                by="MIN OCCURANCE", ascending=False, na_position="last"
            ).reset_index(drop=True)

            for i in range(len(colors_sorted)):
                row = colors_sorted.iloc[i]
                min_occ = row["MIN OCCURANCE"]
                max_occ = row["MAX OCCURANCE"]

                try:
                    min_occ = (
                        float("-inf")
                        if pd.isnull(min_occ) or str(min_occ).strip() == ""
                        else float(min_occ)
                    )
                except:
                    min_occ = float("-inf")

                try:
                    max_occ = (
                        float("inf")
                        if pd.isnull(max_occ) or str(max_occ).strip() == ""
                        else float(max_occ)
                    )
                except:
                    max_occ = float("inf")

                self.explicit_ranges_2.append(
                    {"COLOR": row["COLOR"], "MIN": min_occ, "MAX": max_occ}
                )

        for rng in self.explicit_ranges_2:
            if rng["MIN"] <= number_of_occurences <= rng["MAX"]:
                return rng["COLOR"]

        return "BLUE"

    def get_color_rgb(self, color_name):
        # 28 Colors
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
        return colors.get(color_name, colors["BLUE"])

    def generate_layer_json(self):
        print(Fore.CYAN + "Generating MITRE Layer JSON...")

        # Filter only matched techniques that have an ID
        matched_df = self.output_df[
            (self.output_df["MATCHED"] == True)
            & (self.output_df["external_id"].notnull())
        ]

        # Get unique techniques identified
        unique_tids = matched_df["external_id"].unique()
        # add the hilight the rest of the techniques with default color blue
        self.rest_tids = [
            tid
            for tid in self.all_attack_techniques_df["external_id"].unique()
            if tid not in unique_tids
        ]
        techniques_list = []
        for tid in tqdm(
            unique_tids, desc=Fore.MAGENTA + "Building Layer JSON", colour="magenta"
        ):
            # Get metadata for this technique
            row = matched_df[matched_df["external_id"] == tid].iloc[0]

            # Count tactics (kill_chain_phases) to mimic legacy behavior
            count = 1
            phases = row.get("kill_chain_phases")

            if phases is not None:
                if isinstance(phases, str):
                    try:
                        # Attempt to parse stringified list from Excel
                        phases = ast.literal_eval(phases)
                        if isinstance(phases, list):
                            count = len(phases)
                    except Exception:
                        pass
                elif isinstance(phases, list):
                    count = len(phases)

            # Determine which color mapping to use
            color_name = self.select_based_occurance(count)
            if row.get("source_column") == "mitre_id_2":
                color_name = self.select_based_occurance_2(count)
            rgb_val = self.get_color_rgb(color_name)
            hex_val = rgb_to_hex(rgb_val)
            if isinstance(phases, list):
                for phase in phases:
                    techniques_list.append(
                        {
                            "techniqueID": tid,
                            "tactic": phase.get("phase_name", ""),
                            "color": hex_val,
                            "comment": f"Tactics: {count}, Color: {color_name}",
                            "enabled": True,
                            "metadata": [],
                            "links": [],
                            "showSubtechniques": True,
                        }
                    )
            else:
                techniques_list.append(
                    {
                        "techniqueID": tid,
                        "color": hex_val,
                        "comment": f"Tactics: {count}, Color: {color_name}",
                        "enabled": True,
                        "metadata": [],
                        "links": [],
                        "showSubtechniques": True,
                    }
                )
        for tid in tqdm(
            self.rest_tids,
            desc=Fore.MAGENTA + "Adding Unmatched Techniques",
            colour="magenta",
        ):
            row = self.all_attack_techniques_df[
                self.all_attack_techniques_df["external_id"] == tid
            ].iloc[0]
            # Count tactics (kill_chain_phases) to mimic legacy behavior
            count = 1
            phases = row.get("kill_chain_phases")

            if phases is not None:
                if isinstance(phases, str):
                    try:
                        # Attempt to parse stringified list from Excel
                        phases_data = ast.literal_eval(phases)
                        if isinstance(phases_data, list):
                            count = len(phases_data)
                    except Exception:
                        pass
                elif isinstance(phases, list):
                    count = len(phases)
            color_name = self.select_based_occurance(0)
            rgb_val = self.get_color_rgb(color_name)
            hex_val = rgb_to_hex(rgb_val)
            if isinstance(phases, list):
                for phase in phases:
                    techniques_list.append(
                        {
                            "techniqueID": tid,
                            "tactic": phase.get("phase_name", ""),
                            "color": hex_val,
                            "comment": "Not Matched - Default Color",
                            "enabled": not self.hide_disabled,
                            "metadata": [],
                            "links": [],
                            "showSubtechniques": True,
                        }
                    )
            else:
                techniques_list.append(
                    {
                        "techniqueID": tid,
                        "color": hex_val,
                        "comment": "Not Matched - Default Color",
                        "enabled": not self.hide_disabled,
                        "metadata": [],
                        "links": [],
                        "showSubtechniques": True,
                    }
                )

        # Define Filters based on self.include
        platforms = [k for k, v in self.include.items() if v]
        description = "Color Occurrence Ranges:\n"
        for index, row in self.colors_df.iterrows():
            description += f" {row['COLOR']}: {int(row['MIN OCCURANCE']) if pd.notnull(row['MIN OCCURANCE']) else '-infinity'} to {int(row['MAX OCCURANCE']) if pd.notnull(row['MAX OCCURANCE']) else 'infinity'}\t"
            if len(self.colors_df) - 1 != index:
                description += "|| "
        layer = {
            "name": "AWS",
            "versions": {"attack": "18", "navigator": "5.3.0", "layer": "4.5"},
            "domain": "enterprise-attack",
            "description": description,
            "filters": {
                "platforms": platforms if platforms else list(self.include.keys())
            },
            "sorting": 0,
            "layout": {
                "layout": "side",
                "aggregateFunction": "average",
                "showID": False,
                "showName": True,
                "showAggregateScores": self.showAggregateScores,
                "countUnscored": False,
                "expandedSubtechniques": "all",
            },
            "hideDisabled": self.hide_disabled,
            "techniques": techniques_list,
            "gradient": {
                "colors": ["#ff6666ff", "#ffe766ff", "#8ec843ff"],
                "minValue": 0,
                "maxValue": 100,
            },
            "legendItems": [],
            "metadata": [],
            "links": [],
            "showTacticRowBackground": False,
            "tacticRowBackground": "#dddddd",
            "selectTechniquesAcrossTactics": True,
            "selectSubtechniquesWithParent": False,
            "selectVisibleTechniques": False,
        }

        json_path = os.path.join(self.output_dir, "generated_layer.json")
        with open(json_path, "w") as f:
            json.dump(layer, f, indent=4)

        print(f"Layer JSON generated at: {json_path}")
        return json_path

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
                    # Check if this mitre_id exists in matched results
                    mitre_id_val = s["mitre_id"]
                    if pd.notnull(mitre_id_val) and str(mitre_id_val).strip() != "":
                        # Look for this ID in the original input that was processed
                        matched_rows = self.output_df[
                            self.output_df.get("mitre_id", "") == mitre_id_val
                        ]
                        if matched_rows.empty:
                            # If not found in output, it means unmatched
                            style = "background-color: red"
                        elif matched_rows["MATCHED"].values[0] == False:
                            style = "background-color: red"
                except:
                    pass
            elif col == "mitre_id_2" and "mitre_id_2" in self.input_df.columns:
                try:
                    # Check if this mitre_id_2 exists in matched results
                    mitre_id_2_val = s["mitre_id_2"]
                    if pd.notnull(mitre_id_2_val) and str(mitre_id_2_val).strip() != "":
                        # Look for this ID in the original input that was processed
                        matched_rows = self.output_df[
                            self.output_df.get("mitre_id_2", "") == mitre_id_2_val
                        ]
                        if matched_rows.empty:
                            # If not found in output, it means unmatched
                            style = "background-color: red"
                        elif matched_rows["MATCHED"].values[0] == False:
                            style = "background-color: red"
                except:
                    pass
            styles.append(style)
        return styles

    def run(self):
        print(Fore.YELLOW + "Starting browser automation...")
        layer_file = self.generate_layer_json()

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()

            print(Fore.YELLOW + "Navigating to MITRE ATT&CK Navigator...")
            page.goto("https://mitre-attack.github.io/attack-navigator/", timeout=60000)

            print(Fore.YELLOW + "Uploading Layer JSON...")
            # --- UPLOAD JSON LAYER ---
            # Instead of manually creating a layer and clicking around, we upload the file match.
            page.get_by_text("Open Existing Layer").click()

            # Handle file chooser
            with page.expect_file_chooser() as fc_info:
                page.get_by_text(
                    "Upload from local"
                ).click()  # Sometimes file input is hidden
                # Alternatively usually clicking the "Upload from local" triggers it immediately if it's a label for input
                # Let's try to just wait for the chooser after the previous click

            file_chooser = fc_info.value
            file_chooser.set_files(layer_file)

            # Wait for layer to render
            print(Fore.GREEN + "Waiting for layer to render...")
            page.wait_for_selector("technique-cell", timeout=3000000)

            print(Fore.GREEN + "Exporting SVG...")
            # --- EXPORT TO SVG ---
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
            save_path = os.path.join(
                os.path.dirname(__file__), "OUTPUT", "DE_AWS_Priorities.svg"
            )
            download.save_as(save_path)
            print(Fore.CYAN + f"SVG saved to: {save_path}")
            time.sleep(2)

            print(Fore.GREEN + "Automation successfully completed.")
        if self.file_type == "xlsx":
            self.input_df = self.input_df.dropna(axis=1, how="all")
            # Highlight unmatched mitre_ids for both columns it will return list of styles
            styled_df = self.input_df.style.apply(self.highlight_unmatched, axis=1)

            styled_df.to_excel(
                os.path.join(os.path.dirname(__file__), "INPUT", "DE_AWS.xlsx"),
                index=False,
                engine="openpyxl",
            )
        try:
            if browser:
                browser.close()
        except:
            pass


if __name__ == "__main__":
    # Example usage
    # include_platforms = ["Windows", "macOS", "Linux", "PRE", "Office 365", "Office Suite", "Network", "Identity Provider", "ESXi", "IaaS", "Containers", "SaaS"]
    # Initialize and run
    automation = MITREAttackAutomationOptimized(
        hide_disabled=True,
        needs_update=False,
        include=["IaaS", "Containers", "SaaS"],
        showAggregateScores=False,
    )
    automation.run()
