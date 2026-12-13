"""Small circular info badges with hover/click explanations for complex settings."""

from __future__ import annotations

import tkinter as tk

from . import art as art_mod


class InfoBadge(tk.Canvas):
    """A 16x16 circular 'i' badge that displays a plain-language tooltip on hover or click."""

    def __init__(self, parent, text: str, bg: str = art_mod.PANEL):
        super().__init__(parent, width=16, height=16, highlightthickness=0,
                         borderwidth=0, background=bg, cursor="hand2")
        self.help_text = text
        self._tip: tk.Toplevel | None = None
        self._oval = self.create_oval(1, 1, 15, 15, outline=art_mod.BRONZE, fill=art_mod.FIELD, width=1)
        self._glyph = self.create_text(8, 8, text="i", fill=art_mod.BRONZE, font=("TkDefaultFont", 8, "bold"))
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<Button-1>", self._on_click)
        self.bind("<Destroy>", self._on_destroy)

    def _on_enter(self, _event=None) -> None:
        self.itemconfigure(self._oval, fill=art_mod.HOVER, outline=art_mod.BRONZE_HOVER)
        self.itemconfigure(self._glyph, fill=art_mod.IVORY)
        self.show()

    def _on_leave(self, _event=None) -> None:
        self.itemconfigure(self._oval, fill=art_mod.FIELD, outline=art_mod.BRONZE)
        self.itemconfigure(self._glyph, fill=art_mod.BRONZE)
        self.hide()

    def _on_click(self, _event=None) -> None:
        if self._tip is not None:
            self.hide()
        else:
            self.show()

    def _on_destroy(self, _event=None) -> None:
        self.hide()

    def show(self) -> None:
        if self._tip is not None:
            return
        try:
            x = self.winfo_rootx() + 20
            y = self.winfo_rooty() - 4
        except tk.TclError:
            return
        tip = tk.Toplevel(self)
        tip.wm_overrideredirect(True)
        tip.wm_geometry(f"+{x}+{y}")
        frame = tk.Frame(tip, background=art_mod.FIELD, highlightbackground=art_mod.BRONZE,
                         highlightthickness=1, padx=8, pady=6)
        frame.pack()
        tk.Label(frame, text=self.help_text, background=art_mod.FIELD, foreground=art_mod.IVORY,
                 justify="left", wraplength=280, font=("TkDefaultFont", 9)).pack()
        self._tip = tip

    def hide(self) -> None:
        tip = self._tip
        self._tip = None
        if tip is not None:
            try:
                tip.destroy()
            except tk.TclError:
                pass
