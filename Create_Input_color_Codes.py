import openpyxl
from openpyxl.styles import PatternFill, Font, Border, Side
from openpyxl.worksheet.datavalidation import DataValidation
from openpyxl.formatting.rule import CellIsRule
from openpyxl.worksheet.table import Table, TableStyleInfo
import os

def create_color_dropdown_excel(file_path):
    """
    Create an Excel file with a color dropdown that changes cell background color
    without using macros - fixed version. Also formats the data as a table with colored header.
    """
    # Create a new workbook and select the active sheet
    workbook = openpyxl.Workbook()
    sheet = workbook.active
    sheet.title = "ColorSheet"
    
    # Set up headers
    sheet['A1'] = "COLOR"
    sheet['B1'] = "MIN OCCURANCE"
    sheet['C1'] = "MAX OCCURANCE"
    
    # Define colors and their hex values
    colors = {
        "RED": "E60D0D",
        "INDIAN RED": "FC3B3B",
        "LIGHT CORAL": "FC6B6B",
        "ROSY BROWN": "FCA2A2",
        "ORANGE": "E6550D",
        "SANDY BROWN": "FD8D3C",
        "LIGHT SALMON": "FDAE6B",
        "PEACH PUFF": "FDD0A2",
        "YELLOW": "E6D60D",
        "BRIGHT YELLOW": "FCE93B",
        "KHAKI": "FCF26B",
        "PALE GOLDENROD": "FCF3A2",
        "GREEN": "31A354",
        "LIME GREEN": "74C476",
        "LIGHT GREEN": "A1D99B",
        "HONEYDEW": "C7E9C0",
        "BLUE": "3182BD",
        "CORNFLOWER BLUE": "6BAED6",
        "SKY BLUE": "9ECAE1",
        "LIGHT SKY BLUE": "C6DBEF",
        "PURPLE": "756BB1",
        "MEDIUM PURPLE": "9E9AC8",
        "THISTLE": "BCBDDC",
        "LAVENDER": "DADAEB",
        "GRAY": "636363",
        "MEDIUM GRAY": "969696",
        "SILVER": "BDBDBD",
        "GAINSBORO": "D9D9D9"
    }
    
    # Create a named range for the color list
    # First, create a sheet for the color list
    color_sheet = workbook.create_sheet("ColorList")
    
    # Add colors to the color list sheet
    for i, color_name in enumerate(colors.keys(), start=1):
        color_sheet[f'A{i}'] = color_name
        
        # Apply the color to the cell for visual reference
        color_sheet[f'A{i}'].fill = PatternFill(
            start_color=colors[color_name],
            end_color=colors[color_name],
            fill_type="solid"
        )
    
    # Create data validation (dropdown) for cells A2:A100
    # Use direct list of values instead of a reference to avoid issues
    color_list = ','.join(colors.keys())
    
    # Check if the list is too long for direct validation
    if len(color_list) < 255:  # Excel has a limit on formula length
        # Use direct list
        dv = DataValidation(type="list", formula1=f'"{color_list}"', allow_blank=True)
    else:
        # Use reference to the ColorList sheet
        dv = DataValidation(type="list", formula1="ColorList!$A$1:$A$31", allow_blank=True)
    
    dv.add('A2:A100')
    sheet.add_data_validation(dv)
    
    # Add conditional formatting rules for each color
    for color_name, hex_color in colors.items():
        # Create a rule that applies the color when the cell value equals the color name
        rule = CellIsRule(
            operator='equal',
            formula=[f'"{color_name}"'],
            stopIfTrue=False,
            fill=PatternFill(start_color=hex_color, end_color=hex_color, fill_type="solid")
        )
        
        # Apply the rule to the range
        sheet.conditional_formatting.add('A2:A100', rule)
    
    # Hide the color list sheet if we're using a reference
    if len(color_list) >= 255:
        color_sheet.sheet_state = 'hidden'
    else:
        # If we're not using the color list for validation, we can delete it
        workbook.remove(color_sheet)
    
    # Add some sample data for demonstration
    sheet['A2'] = "RED"
    sheet['B2'] = 1
    sheet['C2'] = 2
    sheet['A3'] = "BLUE"
    sheet['B3'] = 3
    sheet['C3'] = 7
    
    # Convert the data to a table
    # Define table range - adjust end row as needed
    table_range = f"A1:C100"  # Adjust the range as needed
    
    # Create a table
    table = Table(displayName="ColorTable", ref=table_range)
    
    # Add a default style with striped rows and banded columns
    style = TableStyleInfo(
        name="TableStyleMedium9",  # Choose a built-in style
        showFirstColumn=False,
        showLastColumn=False,
        showRowStripes=True,
        showColumnStripes=False
    )
    table.tableStyleInfo = style
    
    # Add the table to the worksheet
    sheet.add_table(table)
    
    # Format the header row with a custom color
    header_fill = PatternFill(start_color="4F81BD", end_color="4F81BD", fill_type="solid")  # Blue header
    header_font = Font(bold=True, color="FFFFFF")  # White bold text
    
    # Apply formatting to header row
    for cell in sheet[1]:
        cell.fill = header_fill
        cell.font = header_font
    
    # Add borders to the table
    thin_border = Border(
        left=Side(style='thin'),
        right=Side(style='thin'),
        top=Side(style='thin'),
        bottom=Side(style='thin')
    )
    
    # Apply borders to all cells in the table range
    for row in sheet[table_range]:
        for cell in row:
            cell.border = thin_border
    
    # Save the workbook
    workbook.save(file_path)
    print(f"Excel file created at {file_path}")
    print("The dropdown in column A will change cell color when a color is selected.")
    print("Data has been formatted as a table with a colored header.")

if __name__ == "__main__":
    file_path = os.path.join(os.path.dirname(__file__), "INPUT", "color_dropdown.xlsx")
    create_color_dropdown_excel(file_path)
