# utils/colors.py
"""
utils/colors.py
ANSI escape codes for formatting and coloring terminal output.
"""

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
RESET = "\033[0m"

# Standardized colored prefixes
INFO = f"{CYAN}[*]{RESET} "
SUCCESS = f"{GREEN}[+]{RESET} "
FAILURE = f"{RED}[-]{RESET} "
WARNING = f"{YELLOW}[!]{RESET} "
