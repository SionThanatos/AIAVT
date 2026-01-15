"""
Phase 1: Automated Execution Environment
Component: UI Automation (Heuristic Input)

Responsibility:
- Implements 'Heuristic User Simulation' from the Paper.
- Sends generic inputs (INSERT, HOME, F1-F4) to trigger menus.
- Simulates 'Blind Clicking' and movement (WASD) to activate passive cheats.
"""

import time
import logging
import ctypes
import random
from ctypes import wintypes

# Win32 Constants
INPUT_MOUSE = 0
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_ABSOLUTE = 0x8000
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004

# Keys
VK_INSERT = 0x2D
VK_HOME = 0x24
VK_END = 0x23
VK_F1 = 0x70
VK_F2 = 0x71
VK_F3 = 0x72
VK_F4 = 0x73
VK_W = 0x57
VK_A = 0x41
VK_S = 0x53
VK_D = 0x44

# Structures
class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wintypes.WORD),
                ("wScan", wintypes.WORD),
                ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.c_ulonglong)]

class MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", wintypes.LONG),
                ("dy", wintypes.LONG),
                ("mouseData", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.c_ulonglong)]

class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD),
                ("ki", KEYBDINPUT), # union but simplifying for py
                ("mi", MOUSEINPUT)] # simplified overlapping

    # Correct Union handling requires proper definition, but for simple sendinput:
    class _INPUT_UNION(ctypes.Union):
        _fields_ = [("ki", KEYBDINPUT), ("mi", MOUSEINPUT), ("hi", ctypes.c_void_p)]
    _anonymous_ = ("u",)
    _fields_ = [("type", wintypes.DWORD), ("u", _INPUT_UNION)]

class CheatUiDriver:
    def __init__(self, target_window_title):
        self.window_title = target_window_title
        self.connected = False
        logging.basicConfig(level=logging.INFO)
        self.logger = logging.getLogger("UI_Automation")
        self.user32 = ctypes.windll.user32

    def _send_key(self, vk_code):
        """Sends a single key press and release."""
        inputs = []
        
        # Press
        inp_down = INPUT()
        inp_down.type = INPUT_KEYBOARD
        inp_down.u.ki.wVk = vk_code
        inputs.append(inp_down)
        
        # Release
        inp_up = INPUT()
        inp_up.type = INPUT_KEYBOARD
        inp_up.u.ki.wVk = vk_code
        inp_up.u.ki.dwFlags = KEYEVENTF_KEYUP
        inputs.append(inp_up)
        
        self.user32.SendInput(len(inputs), ctypes.byref(inputs[0]), ctypes.sizeof(INPUT))

    def _click_mouse(self, x_ratio, y_ratio):
        """Clicks at a screen-relative position (0.0 - 1.0)."""
        screen_w = self.user32.GetSystemMetrics(0)
        screen_h = self.user32.GetSystemMetrics(1)
        
        abs_x = int(x_ratio * 65535)
        abs_y = int(y_ratio * 65535)
        
        inputs = []
        
        # Move & Click
        inp = INPUT()
        inp.type = INPUT_MOUSE
        inp.u.mi.dx = abs_x
        inp.u.mi.dy = abs_y
        inp.u.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_LEFTUP
        inputs.append(inp)
        
        self.user32.SendInput(len(inputs), ctypes.byref(inputs[0]), ctypes.sizeof(INPUT))

    def connect(self):
        """Checks if window exists (Symbolic)."""
        hwnd = self.user32.FindWindowA(None, self.window_title.encode('utf-8'))
        if hwnd:
            self.connected = True
            self.logger.info(f"Target Window Found: {hex(hwnd)}")
            # Activate it
            self.user32.SetForegroundWindow(hwnd)
            return True
        else:
            self.logger.warning("Target Window NOT found. (Simulation Mode might trigger anyway)")
            return False # For demo, we might act anyway

    def perform_heuristic_activation(self):
        """
        Executes the 'Automated Interaction' phase from the paper.
        """
        self.logger.info("Starting Heuristic Activation Sequence...")
        
        # 1. Hotkey Enumeration
        hotkeys = [VK_INSERT, VK_HOME, VK_END, VK_F1, VK_F2, VK_F3, VK_F4]
        for key in hotkeys:
            self.logger.info(f"Pressing Hotkey: {key}")
            self._send_key(key)
            time.sleep(0.5)
            
            # Blind Clicks after opening menu
            self.logger.info("  > Blind Clicking Menu Options...")
            self._click_mouse(0.5, 0.5) # Center
            time.sleep(0.1)
            self._click_mouse(0.4, 0.5) # Left-Center
            time.sleep(0.1)
            self._click_mouse(0.6, 0.5) # Right-Center
            time.sleep(0.2)

    def perform_user_simulation(self, duration_sec=10):
        """
        Executes 'Heuristic User Simulation' (Movement/Look) to trigger passive cheats.
        """
        self.logger.info(f"Starting User Simulation for {duration_sec}s...")
        start_time = time.time()
        
        while time.time() - start_time < duration_sec:
            # Simulate Movement (W/A/S/D - generic walk)
            key = random.choice([VK_W, VK_A, VK_S, VK_D])
            self._send_key(key)
            
            # Simulate Mouse Look (Camera Rotation) - Trigger ViewAngle Aimbots
            move_x = random.randint(-100, 100)
            move_y = random.randint(-50, 50)
            
            inp = INPUT()
            inp.type = INPUT_MOUSE
            inp.u.mi.dx = move_x
            inp.u.mi.dy = move_y
            inp.u.mi.dwFlags = MOUSEEVENTF_MOVE
            self.user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))
            
            time.sleep(0.5)

if __name__ == "__main__":
    # Test Stub
    driver = CheatUiDriver("Notepad") # Test with Notepad for safety
    if driver.connect(): # Manually open Notepad to test typing
        driver.perform_heuristic_activation()
        driver.perform_user_simulation(5)
