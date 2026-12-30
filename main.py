import curses
import subprocess
import os
import sys
import pkgutil
import importlib
import inspect
from config import validate_environment

# Import the base class and the engines package for dynamic loading
import engines
from engines.base_plugin import BasePlugin
import random

# ============================================
# GLOBAL ASCII ART
# ============================================
SORANIN_ASCII_ART = r"""

                        ░░░░░░░░░░░░░░░░░░░░░░░░     
                  ░░░░░░░░░░▒▒░░░░░░░░░░░░░░░░░░░░          
              ░░░░░░░░▒▒▒▒▒▒▓▓▒▒▒▒░░▒▒▒▒▒▒▒▒░░░░░░░░        
            ░░░░░░▒▒▒▒▓▓▒▒▒▒░░░░░░░░░░░░░░░░░░▒▒▒▒░░░░      
          ░░░░▒▒▓▓▓▓▒▒░░▒▒░░▒▒▒▒▒▒▒▒▒▒▒▒░░░░░░░░░░▒▒▒▒░░    
        ░░░░▒▒▓▓▒▒▒▒▒▒▓▓▓▓▓▓▓▓▓▓████▓▓▓▓▓▓▒▒░░░░░░░░▒▒▒▒░░  
      ░░░░▓▓██▒▒░░▒▒▓▓▓▓▓▓▒▒▓▓████▓▓░░  ▓▓██▓▓▒▒░░░░  ▒▒▒▒  
    ░░░░▒▒▓▓▒▒▒▒▓▓██▓▓▒▒░░░░████████▒▒▒▒▒▒▓▓▓▓░░▒▒░░░░  ░░░░
    ░░▒▒▓▓▒▒▓▓▓▓▓▓▓▓▒▒░░░░░░▓▓▒▒▓▓██████▒▒▒▒▓▓  ░░▒▒▒▒░░  ░░
  ░░▒▒▓▓▓▓▓▓▓▓▓▓▓▓▒▒░░      ▓▓▒▒▒▒██████░░▒▒▒▒      ░░▒▒▒▒  
░░░░▓▓▓▓▓▓▓▓▓▓▒▒▒▒▒▒░░      ▓▓▒▒▒▒░░▒▒░░▒▒▒▒▒▒      ░░░░░░▒▒
  ░░▒▒▒▒▒▒▒▒▒▒▒▒░░▒▒░░░░    ░░▓▓░░░░░░▒▒▒▒▒▒░░      ░░░░░░░░
    ░░  ░░░░░░▒▒▒▒▒▒░░░░░░░░  ░░▒▒▒▒▒▒▒▒░░░░░░░░            
          ░░░░░░░░░░▒▒▒▒▒▒░░░░░░  ░░░░░░░░░░░░░░            
              ░░░░░░░░░░░░░░▒▒▒▒▒▒▒▒▒▒░░░░    
                ░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░                   

   [ SORANIN - OSINT FRAMEWORK ] 
"""

class BashAction:
    def __init__(self, name, command):
        self.name = name
        self.command = command

    def execute(self):
        curses.endwin()
        os.system('clear')
        print(f"[*] Running: {self.name}")
        print("=" * 60 + "\n")
        try:
            subprocess.run(self.command, shell=True)
        except Exception as e:
            print(f"[!] Critical error while running: {e}")
        print("\n" + "=" * 60)
        print("\n[[-] Press ENTER to return to the menu...]")
        input()

class PythonAction:
    def __init__(self, name, func, *args, **kwargs):
        self.name = name
        self.func = func
        self.args = args
        self.kwargs = kwargs

    def execute(self):
        curses.endwin()
        os.system('clear')
        try:
            self.func(*self.args, **self.kwargs)
        except Exception as e:
            print(f"\n[!] Critical error in function: {e}")
        print("\n[[-] Press ENTER to return to the menu...]")
        input()

class Menu:
    def __init__(self, title):
        self.title = title
        self.options = []
        self.current_index = 0

    def add_option(self, name, target):
        self.options.append((name, target))

class TUIApplication:
    def __init__(self, stdscr, root_menu):
        self.stdscr = stdscr
        self.menu_stack = [root_menu]
        curses.curs_set(0)
        self.stdscr.keypad(True)
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_RED, -1)
        try:
            curses.init_color(9, 500, 0, 0)
            curses.init_pair(2, 9, -1)
            self.primary_color = curses.color_pair(2)
        except curses.error:
            self.primary_color = curses.color_pair(1)

    def draw_interface(self):
        self.stdscr.clear()
        height, width = self.stdscr.getmaxyx()
        red_color = self.primary_color
        
        if height < 25 or width < 75:
            message = "Terminal too small. Minimum 75x25"
            try:
                self.stdscr.addstr(height // 2, max(0, (width // 2) - (len(message) // 2)), message, red_color)
            except curses.error:
                pass
            self.stdscr.refresh()
            return False

        self.stdscr.attron(red_color)
        self.stdscr.border(0, 0, 0, 0, 0, 0, 0, 0)
        self.stdscr.attroff(red_color)

        current_menu = self.menu_stack[-1]
        ascii_art = SORANIN_ASCII_ART.strip('\n').split('\n')
        title = f"=== {current_menu.title} ==="
        
        subtitle = "[ ↑/↓: Navigate | SPACE: Select | ←: Back | Q: Quit ]" if len(self.menu_stack) > 1 else "[ ↑/↓: Navigate | SPACE: Select | Q: Quit ]"
        total_elements = len(ascii_art) + 5 + len(current_menu.options)
        start_y = (height // 2) - (total_elements // 2)

        self.stdscr.attron(red_color)
        for i, line in enumerate(ascii_art):
            x = (width // 2) - (len(line) // 2)
            try:
                self.stdscr.addstr(start_y + i, max(0, x), line)
            except curses.error:
                pass
        self.stdscr.attroff(red_color)

        title_y = start_y + len(ascii_art) + 2
        try:
            self.stdscr.addstr(title_y, (width // 2) - (len(title) // 2), title, curses.A_BOLD | curses.A_UNDERLINE | red_color)
            self.stdscr.addstr(title_y + 1, (width // 2) - (len(subtitle) // 2), subtitle, red_color)
        except curses.error:
            pass

        options_y = title_y + 3
        for i, (name, _) in enumerate(current_menu.options):
            text = f" {i + 1}. {name} "
            x = (width // 2) - (len(text) // 2)
            try:
                if i == current_menu.current_index:
                    self.stdscr.addstr(options_y + i, x, f">>{text}<<", curses.A_REVERSE | curses.A_BOLD | red_color)
                else:
                    self.stdscr.addstr(options_y + i, x, f"  {text}  ", red_color)
            except curses.error:
                pass

        self.stdscr.refresh()
        return True

    def animate_splash_screen(self):
        ascii_art = SORANIN_ASCII_ART.strip('\n').split('\n')
        noise_chars = ["░", "▒", "▓", "█", "#", "@", "%", "*"]
        total_frames = 18
        
        for frame in range(total_frames + 1):
            self.stdscr.clear()
            height, width = self.stdscr.getmaxyx()
            if height < 25 or width < 75: break
            self.stdscr.attron(self.primary_color)
            self.stdscr.border(0, 0, 0, 0, 0, 0, 0, 0)
            noise_level = 1.0 - (frame / total_frames)
            start_y = (height // 2) - (len(ascii_art) // 2)
            for i, line in enumerate(ascii_art):
                blurred_line = "".join([random.choice(noise_chars) if char not in (" ", "\n") and random.random() < noise_level else char for char in line])
                x = (width // 2) - (len(blurred_line) // 2)
                try: self.stdscr.addstr(start_y + i, max(0, x), blurred_line)
                except curses.error: pass
            self.stdscr.attroff(self.primary_color)
            self.stdscr.refresh()
            curses.napms(80)
        curses.napms(500)

    def run(self):
        self.animate_splash_screen()
        while True:
            has_enough_space = self.draw_interface()
            key = self.stdscr.getch()
            
            if not has_enough_space:
                if key in [ord('q'), ord('Q')]: break
                continue
            
            current_menu = self.menu_stack[-1]
            if key == curses.KEY_UP and current_menu.current_index > 0:
                current_menu.current_index -= 1
            elif key == curses.KEY_DOWN and current_menu.current_index < len(current_menu.options) - 1:
                current_menu.current_index += 1
            elif key == ord(' ') or key == curses.KEY_ENTER or key in [10, 13]:
                target = current_menu.options[current_menu.current_index][1]
                if isinstance(target, Menu): self.menu_stack.append(target)
                elif isinstance(target, (BashAction, PythonAction)): target.execute()
                elif target == "EXIT": break
            elif key == curses.KEY_LEFT or key == ord('b') or key == curses.KEY_BACKSPACE:
                if len(self.menu_stack) > 1: self.menu_stack.pop()
            elif key in [ord('q'), ord('Q')]: break

# ============================================
# DYNAMIC PLUGIN MANAGER
# ============================================
def load_dynamic_plugins(menu: Menu):
    """
    Scans the 'engines' folder, dynamically imports modules, and
    registers every class inheriting from BasePlugin into the menu.
    """
    package = engines
    prefix = package.__name__ + "."
    
    for _, modname, _ in pkgutil.iter_modules(package.__path__, prefix):
        # Avoid importing the base class itself
        if modname == "engines.base_plugin":
            continue
            
        try:
            module = importlib.import_module(modname)
            for class_name, class_obj in inspect.getmembers(module, inspect.isclass):
                if issubclass(class_obj, BasePlugin) and class_obj is not BasePlugin:
                    # Instantiate the plugin
                    plugin = class_obj()
                    # Bind the action to the plugin's 'execute()' method (Template Method)
                    menu.add_option(
                        plugin.menu_name,
                        PythonAction(plugin.menu_name, plugin.execute)
                    )
        except Exception as e:
            # You can log plugin import failures here (e.g., missing dependencies)
            pass


def main(stdscr):
    warnings = validate_environment()
    if warnings:
        curses.endwin()
        print("\n[!] CONFIGURATION WARNINGS:")
        for w in warnings:
            print(f"    - {w}")
        print("\n    Some features may be limited.\n")
        input("[[-] Press ENTER to continue...]")

    main_menu = Menu("SEE THE WORLD IN A DIFFERENT WAY")
    
    # 1. Load Plugins Automatically instead of hardcoding
    load_dynamic_plugins(main_menu)
    
    # 2. Add exit option
    main_menu.add_option("Exit", "EXIT")

    app = TUIApplication(stdscr, main_menu)
    app.run()

if __name__ == "__main__":
    try:
        curses.wrapper(main)
    except KeyboardInterrupt:
        print("\n[!] OSINT-Framework terminated by user.")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Fatal error: {e}")
        sys.exit(1)
    finally:
        print("\n[+] Goodbye.\n")
