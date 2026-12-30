import sys
import os
import re
from datetime import datetime

class TeeLogger:
    """
    Class that duplicates output: console (with colors) + log file (clean and structured).
    Intercepts sys.stdout to safely capture output from threads/async tasks.
    """
    
    def __init__(self, filepath):
        """Initializes the Dual Logger."""
        self.terminal = sys.__stdout__  # Native terminal
        self.filepath = filepath
        self.log_file = None
        self.at_start_of_line = True  # Flag to track real line breaks
        
        # Regex to strip ANSI escape codes
        self.ansi_cleaner = re.compile(r'\x1b\[[0-9;]*[mK]')
        
        self._open_file()
        
        # Patch sys.stdout
        self._original_stdout = sys.stdout
        sys.stdout = self
    
    def _open_file(self):
        """Opens the log file in append mode."""
        try:
            os.makedirs(os.path.dirname(self.filepath), exist_ok=True)
            self.log_file = open(self.filepath, "a", encoding="utf-8")
        except (IOError, OSError) as e:
            self.terminal.write(f"\033[91m[!] Error opening log file: {e}\033[0m\n")
            self.log_file = None
    
    def write(self, message):
        """Writes to terminal (with colors) and to file (sanitized with accurate timestamps)."""
        if not message:
            return

        # 1. Always write the raw message (with ANSI colors) to the terminal
        try:
            self.terminal.write(message)
        except Exception:
            pass
        
        # 2. Process and write the sanitized message to the text file
        if self.log_file:
            try:
                # Strip ANSI color codes
                clean_message = self.ansi_cleaner.sub('', message)
                
                # Process chunk by chunk to place timestamps accurately
                lines = clean_message.split('\n')
                for i, line in enumerate(lines):
                    # If this is a subsequent chunk from splitting by '\n'
                    if i > 0:
                        self.log_file.write('\n')
                        self.at_start_of_line = True
                    
                    if line:
                        if self.at_start_of_line:
                            timestamp = datetime.now().strftime("[%Y-%m-%d %H:%M:%S] ")
                            self.log_file.write(timestamp)
                            self.at_start_of_line = False
                        self.log_file.write(line)
                        
                self.log_file.flush()
            except Exception:
                pass
    
    def flush(self):
        """Flushes output buffers."""
        try:
            self.terminal.flush()
        except Exception:
            pass
        if self.log_file:
            try:
                self.log_file.flush()
            except Exception:
                pass
    
    def close(self):
        """Restores sys.stdout and safely closes the file."""
        sys.stdout = self._original_stdout
        if self.log_file:
            self.log_file.close()
            self.log_file = None
    
    def __del__(self):
        """Ensures the file is closed when the object is destroyed."""
        if hasattr(self, 'log_file') and self.log_file:
            self.close()


def setup_dual_logger(target_name):
    """
    Configures the Dual Logger with initial ANSI styling.
    Creates a unique subfolder per target and timestamp,
    returning the logger instance and the base directory path.
    """
    from config import RESULTS_FOLDER
    from utils.colors import CYAN, BOLD, RESET
    
    # Requested folder format: YYYY-MM-DD_HH-MM-SS
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    # Sanitize target_name for safe folder names
    safe_target = target_name.replace("+", "plus").replace("@", "_at_")
    
    # Build unique folder path
    folder_name = f"{safe_target}_{timestamp}"
    folder_path = os.path.join(RESULTS_FOLDER, folder_name)
    
    # Create master directory for this audit
    os.makedirs(folder_path, exist_ok=True)
    
    # Base text log file
    filepath = os.path.join(folder_path, "report.txt")
    
    sys.stdout.write(f"\n{CYAN}{BOLD}[+] Starting Dual Logger -> Directory: {folder_path}{RESET}\n")
    sys.stdout.write(f"{CYAN}" + "=" * 60 + f"{RESET}\n")
    sys.stdout.write(f"{CYAN}{BOLD}[+] Target:{RESET} {target_name}\n")
    sys.stdout.write(f"{CYAN}{BOLD}[+] Date:{RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    sys.stdout.write(f"{CYAN}" + "=" * 60 + f"{RESET}\n\n")
    
    # Return tuple to enable post-analysis CSV and JSON export
    return TeeLogger(filepath), folder_path