import pandas as pd
import os

try:
    df = pd.read_excel('INPUT/color_dropdown.xlsx')
    print("Columns:", df.columns.tolist())
    print("\nContent:")
    print(df)
except Exception as e:
    print(e)
