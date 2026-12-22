import sys
import tkinter as tk
from cryptovault.gui import App

if __name__ == '__main__':
    if sys.platform == 'win32':
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # sharp text on scaled displays
    root = tk.Tk()
    App(root)
    root.mainloop()
