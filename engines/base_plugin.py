from abc import ABC, abstractmethod
import asyncio
import aiohttp
import json
import os
from typing import Dict, Any

from utils.logger import setup_dual_logger

class BasePlugin(ABC):
    
    @property
    @abstractmethod
    def menu_name(self) -> str:
        """Plugin name that will appear in the dynamic curses menu."""
        pass

    @property
    @abstractmethod
    def input_prompt(self) -> str:
        """Prompt text shown to the user to request the target input."""
        pass

    def normalize_input(self, target: str) -> str:
        """Allows plugins to sanitize or normalize input (e.g., adding + to a phone number)."""
        return target.strip()

    @abstractmethod
    def validate_input(self, target: str) -> bool:
        """Strict validation function for the target."""
        pass

    @abstractmethod
    async def run_async(self, target: str, session: aiohttp.ClientSession) -> Dict[str, Any]:
        """Main asynchronous logic the plugin must execute. Returns the results dictionary."""
        pass

    @abstractmethod
    def export_to_csv(self, data: Dict[str, Any], folder_path: str) -> None:
        """Logic to flatten the dictionary and save it as report.csv."""
        pass

    def prompt_input(self) -> str:
        """Prompts the user for input in the standard terminal."""
        print("\n" + "=" * 60)
        print(f"  {self.input_prompt}")
        print("=" * 60)
        return input(">> ").strip()

    def execute(self) -> None:
        """
        Template Method: Orchestrates the entire audit flow without duplicating code in subclasses.
        Executed from main.py with curses suspended.
        """
        raw_target = self.prompt_input()
        if not raw_target:
            print("[!] No input provided. Returning to menu.")
            return
            
        target = self.normalize_input(raw_target)
        if not self.validate_input(target):
            print(f"[!] Invalid or unsupported input. Aborting investigation.")
            return

        # 1. Create dynamic folder and start the Logger
        logger, folder_path = setup_dual_logger(target)
        
        try:
            # 2. Run asynchronous data collection
            report_data = asyncio.run(self._runner(target))
            
            # 3. Standardized JSON export
            json_path = os.path.join(folder_path, 'report.json')
            with open(json_path, 'w', encoding='utf-8') as f:
                json.dump(report_data, f, indent=4, ensure_ascii=False)
                
            # 4. CSV export (delegated to subclass)
            self.export_to_csv(report_data, folder_path)
            
        except KeyboardInterrupt:
            print("\n[!] Investigation interrupted by user")
        except Exception as e:
            print(f"\n[!] Critical error during investigation: {e}")
        finally:
            logger.close()
            print(f"\n[+] Results successfully saved to: {folder_path}")
            print(f"    Generated files: report.txt, report.json, report.csv")

    async def _runner(self, target: str) -> Dict[str, Any]:
        """Initializes the shared aiohttp session and calls the subclass run_async method."""
        # Semaphore limits can be centralized here
        connector = aiohttp.TCPConnector(limit=15, limit_per_host=5)
        timeout = aiohttp.ClientTimeout(total=120)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            return await self.run_async(target, session)
