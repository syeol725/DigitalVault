"""DigitalVault desktop GUI (Tkinter)."""
import contextlib
from datetime import datetime, timezone
import io
import json
import os
import sys
import shutil
import tempfile
import tkinter as tk
import tkinter.font as tkfont
from pathlib import Path
from tkinter import filedialog, ttk

from digital_vault import (
    EXTENSIONS, Vault, app_directory, default_vault_directory, decrypt,
    atomic_write, prompt_new_password,
)


IDLE_LOCK_MS = 5 * 60 * 1000


class DigitalVaultApp:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("DigitalVault")
        self.root.geometry("1180x780")
        self.root.minsize(980, 660)
        self.root.configure(bg="#F3F5F9")
        self.vault = None
        self._idle_lock_after_id = None
        self._style()
        self._login_screen()
        self.root.protocol("WM_DELETE_WINDOW", self._close)
        for sequence in ("<KeyPress>", "<ButtonPress>", "<Motion>", "<MouseWheel>"):
            self.root.bind_all(sequence, self._on_activity, add="+")

    def _on_activity(self, _event=None):
        """금고가 열린 동안의 사용자 입력을 유휴 잠금 타이머에 반영합니다."""
        if self.vault is not None and self.vault.key is not None:
            self._schedule_idle_lock()

    def _schedule_idle_lock(self):
        if self._idle_lock_after_id is not None:
            try:
                self.root.after_cancel(self._idle_lock_after_id)
            except tk.TclError:
                pass
            self._idle_lock_after_id = None
        if self.vault is not None and self.vault.key is not None:
            self._idle_lock_after_id = self.root.after(
                IDLE_LOCK_MS, self._auto_lock
            )

    def _auto_lock(self):
        self._idle_lock_after_id = None
        if self.vault is not None and self.vault.key is not None:
            self._lock()

    def _cancel_idle_lock(self):
        if self._idle_lock_after_id is not None:
            try:
                self.root.after_cancel(self._idle_lock_after_id)
            except tk.TclError:
                pass
            self._idle_lock_after_id = None


    def _style(self):
        """DigitalVault의 색상, 글꼴, 표와 버튼 규격을 한곳에서 관리합니다."""
        self.colors = {
            "canvas": "#0B1220",
            "surface": "#151F32",
            "surface_alt": "#1C2940",
            "text": "#F2F6FC",
            "muted": "#9AAAC1",
            "line": "#2A3A55",
            "accent": "#4F8CFF",
            "accent_hover": "#3477F5",
            "accent_soft": "#203B67",
            "sidebar": "#080F1C",
            "sidebar_text": "#E1EAF8",
            "sidebar_muted": "#8294AF",
        }
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        c = self.colors
        style.configure(
            "Treeview", rowheight=46, font=("Malgun Gothic", 10),
            background=c["surface"], fieldbackground=c["surface"],
            foreground=c["text"], borderwidth=0, relief="flat",
            padding=(12, 6)
        )
        style.configure(
            "Treeview.Heading", font=("Malgun Gothic", 9, "bold"),
            background=c["surface_alt"], foreground="#B8C8DE",
            relief="flat", borderwidth=0, padding=(14, 13)
        )
        style.map(
            "Treeview",
            background=[("selected", c["accent_soft"])],
            foreground=[("selected", "#F2F6FC")]
        )
        style.configure(
            "TButton", font=("Malgun Gothic", 10), padding=(15, 11),
            background="#24324A", foreground="#E5EDF9",
            borderwidth=0, relief="flat", focusthickness=0
        )
        style.map(
            "TButton",
            background=[("active", "#30425F"), ("pressed", "#3A5275")],
            foreground=[("disabled", "#A6ABB1")]
        )
        style.configure(
            "Accent.TButton", font=("Malgun Gothic", 10, "bold"),
            padding=(18, 12), background=c["accent"],
            foreground="#FFFFFF", borderwidth=0, relief="flat",
            focusthickness=0
        )
        style.map(
            "Accent.TButton",
            background=[("active", c["accent_hover"]),
                        ("pressed", c["accent_hover"])]
        )
        style.configure(
            "TLabel", font=("Malgun Gothic", 10),
            background=c["surface"], foreground=c["text"]
        )
        style.configure(
            "Muted.TLabel", font=("Malgun Gothic", 9),
            background=c["surface"], foreground=c["muted"]
        )
        style.configure(
            "Title.TLabel", font=("Malgun Gothic", 20, "bold"),
            background=c["surface"], foreground=c["text"]
        )
        style.configure("Card.TFrame", background=c["surface"])
        style.configure("Sidebar.TFrame", background=c["sidebar"])
        style.configure(
            "Sidebar.TButton", background=c["sidebar"],
            foreground=c["sidebar_text"], borderwidth=0,
            anchor="w", padding=(17, 11),
            font=("Malgun Gothic", 9)
        )
        style.map(
            "Sidebar.TButton",
            background=[("active", "#2B3B52"), ("pressed", "#34465F")],
            foreground=[("active", "#FFFFFF"), ("pressed", "#FFFFFF")]
        )

    def _fade_window_in(self, window):
        """메인 화면과 팝업에 짧고 부드러운 페이드 인 효과를 적용합니다."""
        try:
            window.attributes("-alpha", 0.0)
        except tk.TclError:
            return

        def step(value=0.0):
            try:
                if not window.winfo_exists():
                    return
                value = min(1.0, value + 0.14)
                window.attributes("-alpha", value)
            except tk.TclError:
                return
            if value < 1.0:
                window.after(14, lambda: step(value))

        window.after(10, step)

    def _fade_in(self):
        self._fade_window_in(self.root)

    def _rounded_panel(self, parent, fill=None, padding=14, radius=20):
        """캔버스 기반의 둥근 패널과 내부 콘텐츠 프레임을 만듭니다."""
        fill = fill or self.colors["surface"]
        canvas = tk.Canvas(
            parent, bg=parent.cget("bg"), highlightthickness=0,
            bd=0, relief="flat", height=116
        )
        inner = tk.Frame(canvas, bg=fill)
        window_id = canvas.create_window(
            (padding, padding), window=inner, anchor="nw"
        )

        def redraw(event):
            width = max(1, event.width)
            height = max(1, event.height)
            inset = padding
            canvas.coords(window_id, inset, inset)
            canvas.itemconfigure(
                window_id, width=max(1, width - inset * 2),
                height=max(1, height - inset * 2)
            )
            canvas.delete("rounded-background")
            r = min(radius, max(6, min(width, height) // 4))
            points = [
                r, 1, width-r, 1, width-1, r, width-1, height-r,
                width-r, height-1, r, height-1, 1, height-r, 1, r
            ]
            canvas.create_polygon(
                points, smooth=True, splinesteps=24, fill=fill,
                outline=self.colors["line"], width=1,
                tags="rounded-background"
            )
            canvas.tag_lower("rounded-background", window_id)

        canvas.bind("<Configure>", redraw)
        return canvas, inner

    def _center(self, window, width=460, height=360):
        window.update_idletasks()
        x = (window.winfo_screenwidth() - width) // 2
        y = (window.winfo_screenheight() - height) // 2
        window.geometry(f"{width}x{height}+{x}+{y}")


    def _login_screen(self):
        c = self.colors
        self.login_frame = tk.Frame(self.root, bg=c["canvas"])
        self.login_frame.pack(fill="both", expand=True)

        card_canvas, card = self._rounded_panel(
            self.login_frame, fill=c["surface"], padding=34, radius=24
        )
        card_canvas.place(
            relx=0.5, rely=0.5, anchor="center", width=490, height=470
        )
        card.configure(padx=6, pady=2)

        tk.Label(
            card, text="DigitalVault", bg=c["surface"], fg=c["text"],
            font=("Malgun Gothic", 23, "bold")
        ).pack(anchor="w")
        tk.Label(
            card, text="암호화 문서 금고", bg=c["surface"], fg=c["muted"],
            font=("Malgun Gothic", 10)
        ).pack(anchor="w", pady=(5, 26))

        self.folder_var = tk.StringVar(value=str(default_vault_directory()))
        tk.Label(
            card, text="금고 저장 위치", bg=c["surface"], fg="#48566B",
            font=("Malgun Gothic", 9, "bold")
        ).pack(anchor="w")
        folder_row = tk.Frame(card, bg=c["surface"])
        folder_row.pack(fill="x", pady=(8, 20))
        folder_entry_box = tk.Frame(
            folder_row, bg=c["surface"], highlightthickness=1,
            highlightbackground=c["line"], highlightcolor=c["accent"]
        )
        folder_entry_box.pack(side="left", fill="x", expand=True)
        folder_entry = tk.Entry(
            folder_entry_box, textvariable=self.folder_var, relief="flat", bd=0,
            highlightthickness=0, bg=c["surface"], fg=c["text"],
            insertbackground=c["text"], font=("Malgun Gothic", 9)
        )
        folder_entry.pack(fill="both", expand=True, padx=10, ipady=8)
        ttk.Button(
            folder_row, text="찾기", command=self._choose_folder
        ).pack(side="left", padx=(9, 0))

        tk.Label(
            card, text="비밀번호", bg=c["surface"], fg="#48566B",
            font=("Malgun Gothic", 9, "bold")
        ).pack(anchor="w")
        self.password_var = tk.StringVar()
        password_entry_box = tk.Frame(
            card, bg=c["surface"], highlightthickness=1,
            highlightbackground=c["line"], highlightcolor=c["accent"]
        )
        password_entry_box.pack(fill="x", pady=(8, 18))
        entry = tk.Entry(
            password_entry_box, textvariable=self.password_var, show="●",
            relief="flat", bd=0, highlightthickness=0,
            bg=c["surface"], fg=c["text"], insertbackground=c["text"],
            font=("Malgun Gothic", 11)
        )
        # 입력란 크기는 유지하고, 입력 글자와 커서를 기존 위치에서 1px 아래로 이동합니다.
        entry.pack(fill="both", expand=True, padx=10, ipady=7, pady=(0, 4))
        entry.bind("<Return>", lambda _e: self._authenticate())

        ttk.Button(
            card, text="금고 열기", style="Accent.TButton",
            command=self._authenticate
        ).pack(fill="x")
        ttk.Button(
            card, text="복구 키로 비밀번호 재설정",
            command=self._recover_password
        ).pack(fill="x", pady=(8, 0))
        tk.Label(
            card, text="처음 사용하는 폴더라면 새 금고가 생성됩니다.",
            bg=c["surface"], fg="#8993A3", font=("Malgun Gothic", 8)
        ).pack(anchor="w", pady=(18, 0))
        entry.focus_set()
        self._fade_in()

    def _choose_folder(self):
        folder = filedialog.askdirectory(title="금고 폴더 선택",
                                         initialdir=self.folder_var.get() or str(app_directory()))
        if folder:
            self.folder_var.set(folder)

    def _capture(self, callback):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = callback()
        return result, output.getvalue().strip()

    def _authenticate(self):
        folder_text = self.folder_var.get().strip()
        password = self.password_var.get()
        if not folder_text:
            self._show_message("warning", "입력 확인", "금고 저장 위치를 입력하세요.", parent=self.root)
            return
        if not password.strip():
            self._show_message("warning", "입력 확인", "비밀번호를 입력하세요.", parent=self.root)
            return
        try:
            vault = Vault(Path(folder_text).expanduser())
            if not vault.exists:
                if len(password) < 8:
                    self._show_message("warning", "비밀번호 확인", "새 금고 비밀번호는 8자 이상이어야 합니다.", parent=self.root)
                    return
                confirm = self._ask_string("비밀번호 확인", "새 비밀번호를 한 번 더 입력하세요.",
                                                 show="●", parent=self.root)
                if confirm is None:
                    return
                if password != confirm:
                    self._show_message("error", "확인 실패", "비밀번호가 일치하지 않습니다.", parent=self.root)
                    return
                vault.create(password)
                recovery = getattr(vault, "recovery_key_display", None)
                if recovery:
                    self._show_message("info", "복구 키 보관", "복구 키를 안전한 별도 장소에 보관하세요.\n\n"
                                       + recovery, parent=self.root)
            else:
                _result, output = self._capture(lambda: vault.login(password))
                if vault.key is None:
                    remaining = vault.lock_status()
                    message = (
                        f"로그인 제한 중입니다. {remaining}초 후 다시 시도하세요."
                        if remaining else (output or "비밀번호가 올바르지 않습니다.")
                    )
                    self._show_message("error", "로그인 실패", message, parent=self.root)
                    return
            self.vault = vault
            self._dashboard()
        except Exception as error:
            self._show_message("error", "금고 열기 실패", str(error), parent=self.root)

    def _recover_password(self):
        folder_text = self.folder_var.get().strip()
        if not folder_text:
            self._show_message("warning", "금고 위치", "먼저 금고 폴더를 선택하세요.", parent=self.root)
            return
        try:
            vault = Vault(Path(folder_text).expanduser())
            if not vault.exists:
                self._show_message("error", "복구 실패", "선택한 위치에 금고가 없습니다.", parent=self.root)
                return
            recovery = self._ask_string("복구 키", "보관한 복구 키를 입력하세요:",
                                              show="●", parent=self.root)
            if recovery is None:
                return
            new_password = self._ask_string("새 비밀번호", "새 비밀번호 (8자 이상):",
                                                  show="●", parent=self.root)
            if new_password is None:
                return
            if len(new_password) < 8:
                self._show_message("error", "비밀번호 확인", "비밀번호는 8자 이상이어야 합니다.", parent=self.root)
                return
            confirm = self._ask_string("새 비밀번호 확인", "새 비밀번호를 다시 입력하세요:",
                                             show="●", parent=self.root)
            if confirm is None:
                return
            if confirm != new_password:
                self._show_message("error", "비밀번호 확인", "비밀번호가 일치하지 않습니다.", parent=self.root)
                return
            vault.recover_with_key(recovery, new_password)
            self.vault = vault
            self._dashboard()
            self._show_message("info", "복구 완료", "새 비밀번호로 금고를 복구했습니다.", parent=self.root)
        except Exception as error:
            self._show_message("error", "복구 실패", str(error), parent=self.root)

    def _clear(self):
        # 이전 화면의 Treeview 위젯 참조가 남으면 재로그인 시 TclError가 발생한다.
        self.tree = None
        for child in self.root.winfo_children():
            child.destroy()


    def _dashboard(self):
        self._clear()
        c = self.colors
        shell = tk.Frame(self.root, bg=c["canvas"])
        shell.pack(fill="both", expand=True)
        self._fade_in()

        sidebar = ttk.Frame(shell, style="Sidebar.TFrame", width=228)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        tk.Label(
            sidebar, text="DigitalVault", bg=c["sidebar"],
            fg="#FFFFFF", font=("Malgun Gothic", 17, "bold")
        ).pack(anchor="w", padx=22, pady=(28, 3))
        tk.Label(
            sidebar, text="SECURE DOCUMENT STORAGE",
            bg=c["sidebar"], fg=c["sidebar_muted"],
            font=("Segoe UI", 7, "bold")
        ).pack(anchor="w", padx=23, pady=(0, 30))

        tk.Label(
            sidebar, text="WORKSPACE", bg=c["sidebar"],
            fg="#8290A5", font=("Segoe UI", 8, "bold")
        ).pack(anchor="w", padx=20, pady=(0, 8))

        nav_items = [
            ("▦   문서 보관함", self._refresh_documents),
            ("＋   문서 추가", self._add_document),
            ("⇩   문서 내보내기", self._export_document),
            ("◈   보안 관리", self._security_menu),
            ("▤   백업 및 복구", self._backup_menu),
            ("✓   무결성 검사", self._integrity_check),
            ("ⓘ   금고 정보", self._vault_info),
        ]
        for label, command in nav_items:
            ttk.Button(
                sidebar, text=label, style="Sidebar.TButton",
                command=command
            ).pack(fill="x", padx=9, pady=2)

        bottom = tk.Frame(sidebar, bg=c["sidebar"])
        bottom.pack(side="bottom", fill="x", padx=12, pady=16)
        tk.Frame(bottom, bg="#3A4657", height=1).pack(fill="x", pady=(0, 10))
        ttk.Button(
            bottom, text="잠금 및 종료", style="Sidebar.TButton",
            command=self._lock
        ).pack(fill="x")

        main = tk.Frame(shell, bg=c["canvas"])
        main.pack(side="left", fill="both", expand=True)

        header = tk.Frame(main, bg=c["surface"], padx=32, pady=22)
        header.pack(fill="x")
        title_area = tk.Frame(header, bg=c["surface"])
        title_area.pack(side="left")
        tk.Label(
            title_area, text="문서 보관함", bg=c["surface"],
            fg=c["text"], font=("Malgun Gothic", 20, "bold")
        ).pack(anchor="w")
        tk.Label(
            title_area, text="저장된 문서를 확인하고 관리할 수 있습니다.",
            bg=c["surface"], fg=c["muted"],
            font=("Malgun Gothic", 9)
        ).pack(anchor="w", pady=(4, 0))
        tk.Label(
            header, text="잠금 해제됨", bg="#E8F4ED", fg="#237A4B",
            font=("Malgun Gothic", 9, "bold"), padx=11, pady=6
        ).pack(side="right", anchor="center")

        content = tk.Frame(main, bg=c["canvas"], padx=30, pady=26)
        content.pack(fill="both", expand=True)

        stats = tk.Frame(content, bg=c["canvas"])
        stats.pack(fill="x", pady=(0, 22))
        self.count_label = self._stat_card(
            stats, "저장된 문서", "0 files", padx=(0, 7)
        )
        self.size_label = self._stat_card(
            stats, "암호화 용량", "0 B", padx=(7, 0)
        )

        toolbar = tk.Frame(content, bg=c["canvas"])
        toolbar.pack(fill="x", pady=(0, 12))
        tk.Label(
            toolbar, text="저장된 파일", bg=c["canvas"],
            fg=c["text"], font=("Malgun Gothic", 12, "bold")
        ).pack(side="left")
        ttk.Button(
            toolbar, text="이름 변경", command=self._rename_document
        ).pack(side="right", padx=(7, 0))
        ttk.Button(
            toolbar, text="삭제", command=self._delete_document
        ).pack(side="right", padx=(7, 0))
        ttk.Button(
            toolbar, text="열기", style="Accent.TButton",
            command=self._open_document
        ).pack(side="right")

        table_canvas, table_card = self._rounded_panel(
            content, fill=c["surface"], padding=14, radius=22
        )
        table_canvas.pack(fill="both", expand=True)
        table_card.configure(padx=0, pady=0)
        columns = ("name", "type", "size")
        self.tree = ttk.Treeview(
            table_card, columns=columns, show="headings",
            selectmode="extended"
        )
        self.tree.heading("name", text="파일명", anchor="w")
        self.tree.heading("type", text="형식", anchor="center")
        self.tree.heading("size", text="암호화 크기", anchor="e")
        self.tree.column("name", width=520, minwidth=240, anchor="w")
        self.tree.column("type", width=110, minwidth=90, anchor="center", stretch=False)
        self.tree.column("size", width=150, minwidth=130, anchor="e", stretch=False)
        scrollbar = ttk.Scrollbar(
            table_card, orient="vertical", command=self.tree.yview
        )
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self.tree.bind("<Button-1>", self._toggle_tree_selection)

        self._refresh_documents()
        self._schedule_idle_lock()

    def _dialog_window(self, title, width=560, height=260):
        window = tk.Toplevel(self.root)
        self._fade_window_in(window)
        window.title(title)
        window.configure(bg="#0B1220")
        window.transient(self.root)
        window.resizable(False, False)

        screen_w = window.winfo_screenwidth()
        screen_h = window.winfo_screenheight()
        width = min(width, max(360, screen_w - 48))
        max_height = max(220, screen_h - 72)
        height = min(height, max_height)
        x = max(12, (screen_w - width) // 2)
        y = max(12, (screen_h - height) // 2)
        window.geometry(f"{width}x{height}+{x}+{y}")
        window.grab_set()
        return window

    def _dialog_text(self, parent, message, max_lines=14, width_chars=64):
        """긴 안내는 텍스트 영역만 스크롤하고, 하단 버튼은 별도 영역에 고정합니다."""
        value = str(message)
        font = tkfont.Font(family="Malgun Gothic", size=9)
        max_pixel_width = font.measure("가" * width_chars)
        line_height = max(18, font.metrics("linespace") + 3)

        def wrapped_line_count(line):
            if not line:
                return 1
            count = 1
            current_width = 0
            for char in line:
                char_width = font.measure(char)
                if current_width and current_width + char_width > max_pixel_width:
                    count += 1
                    current_width = char_width
                else:
                    current_width += char_width
            return count

        estimated_lines = sum(wrapped_line_count(line) for line in value.split("\n"))
        estimated_lines = max(1, estimated_lines)
        visible_lines = min(estimated_lines, max_lines)

        frame = tk.Frame(parent, bg="#151F32")
        text = tk.Text(
            frame, width=width_chars, height=visible_lines, wrap="word",
            font=("Malgun Gothic", 9), bg="#151F32", fg="#536176",
            relief="flat", borderwidth=0, padx=0, pady=0,
            cursor="arrow", takefocus=False,
            spacing1=2, spacing3=2
        )
        text.insert("1.0", value)
        text.configure(state="disabled")
        text.pack(side="left", fill="both", expand=True)

        if estimated_lines > max_lines:
            scrollbar = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
            scrollbar.pack(side="right", fill="y")
            text.configure(yscrollcommand=scrollbar.set)

        return frame, visible_lines, line_height

    def _dialog_height(self, visible_lines, line_height, fixed_height):
        screen_h = self.root.winfo_screenheight()
        desired = fixed_height + visible_lines * line_height
        return min(desired, max(220, screen_h - 72))

    def _show_message(self, kind, title, message, parent=None):
        colors = {"info": "#315ECA", "warning": "#B7791F", "error": "#C43D4B"}
        symbols = {"info": "i", "warning": "!", "error": "×"}
        text_value = str(message)
        # 버튼/제목/여백 높이를 먼저 확보하고, 본문만 남은 공간을 사용합니다.
        font = tkfont.Font(family="Malgun Gothic", size=9)
        line_height = max(18, font.metrics("linespace") + 3)
        provisional_lines = min(max(1, sum(max(1, len(line) // 58 + 1) for line in text_value.split("\n"))), 14)
        height = self._dialog_height(provisional_lines, line_height, 184)
        window = self._dialog_window(title, 560, height)

        card = tk.Frame(window, bg="#151F32", padx=28, pady=22)
        card.pack(fill="both", expand=True, padx=12, pady=12)
        top = tk.Frame(card, bg="#151F32")
        top.pack(side="top", fill="x")
        tk.Label(top, text=symbols[kind], bg=colors[kind], fg="#FFFFFF",
                 font=("Segoe UI", 13, "bold"), width=2, height=1).pack(side="left", padx=(0, 12))
        tk.Label(top, text=title, bg="#151F32", fg="#F2F6FC",
                 font=("Malgun Gothic", 13, "bold")).pack(side="left")

        button = ttk.Button(card, text="확인", style="Accent.TButton",
                            command=window.destroy)
        button.pack(side="bottom", anchor="e", pady=(12, 0))

        available_lines = max(2, min(14, (height - 184) // line_height))
        body, _lines, _lh = self._dialog_text(
            card, text_value, max_lines=available_lines, width_chars=64
        )
        body.pack(side="top", fill="both", expand=True, pady=(16, 0))

        window.bind("<Return>", lambda _e: window.destroy())
        window.bind("<Escape>", lambda _e: window.destroy())
        window.wait_window()

    def _ask_yes_no(self, title, message, parent=None):
        result = {"value": False}
        text_value = str(message)
        font = tkfont.Font(family="Malgun Gothic", size=9)
        line_height = max(18, font.metrics("linespace") + 3)
        provisional_lines = min(max(1, sum(max(1, len(line) // 58 + 1) for line in text_value.split("\n"))), 14)
        height = self._dialog_height(provisional_lines, line_height, 178)
        window = self._dialog_window(title, 560, height)

        card = tk.Frame(window, bg="#151F32", padx=28, pady=22)
        card.pack(fill="both", expand=True, padx=12, pady=12)
        tk.Label(card, text=title, bg="#151F32", fg="#F2F6FC",
                 font=("Malgun Gothic", 13, "bold")).pack(side="top", anchor="w")

        # 버튼을 먼저 하단에 배치해 본문 길이와 관계없이 항상 보이도록 합니다.
        actions = tk.Frame(card, bg="#151F32")
        actions.pack(side="bottom", fill="x", pady=(14, 0))
        ttk.Button(actions, text="취소", command=window.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(actions, text="확인", style="Accent.TButton",
                   command=lambda: (result.update(value=True), window.destroy())).pack(side="right")

        available_lines = max(2, min(14, (height - 178) // line_height))
        body, _lines, _lh = self._dialog_text(
            card, text_value, max_lines=available_lines, width_chars=64
        )
        body.pack(side="top", fill="both", expand=True, pady=(16, 0))

        window.bind("<Return>", lambda _e: (result.update(value=True), window.destroy()))
        window.bind("<Escape>", lambda _e: window.destroy())
        window.wait_window()
        return result["value"]

    def _ask_string(self, title, prompt, **kwargs):
        result = {"value": None}
        show = kwargs.get("show")
        initial = kwargs.get("initialvalue", "")
        prompt_text = str(prompt)
        font = tkfont.Font(family="Malgun Gothic", size=9)
        line_height = max(18, font.metrics("linespace") + 3)
        provisional_lines = min(max(1, sum(max(1, len(line) // 58 + 1) for line in prompt_text.split("\n"))), 8)
        height = self._dialog_height(provisional_lines, line_height, 222)
        window = self._dialog_window(title, 560, height)

        card = tk.Frame(window, bg="#151F32", padx=28, pady=22)
        card.pack(fill="both", expand=True, padx=12, pady=12)
        tk.Label(card, text=title, bg="#151F32", fg="#F2F6FC",
                 font=("Malgun Gothic", 13, "bold")).pack(side="top", anchor="w")

        actions = tk.Frame(card, bg="#151F32")
        actions.pack(side="bottom", fill="x", pady=(14, 0))
        ttk.Button(actions, text="취소", command=window.destroy).pack(side="right", padx=(8, 0))

        value = tk.StringVar(value=initial or "")
        validation = tk.Label(
            card, text="", bg="#151F32", fg="#C0392B",
            font=("Malgun Gothic", 8), anchor="w"
        )

        def submit():
            if show and not value.get().strip():
                validation.configure(
                    text="비밀번호를 입력하세요." if "비밀번호" in prompt_text else "내용을 입력하세요."
                )
                validation.pack(side="bottom", anchor="w", pady=(6, 0))
                entry.focus_set()
                return
            result["value"] = value.get()
            window.destroy()

        ttk.Button(actions, text="확인", style="Accent.TButton", command=submit).pack(side="right")

        input_entry_box = tk.Frame(
            card, bg="#151F32", highlightthickness=1,
            highlightbackground="#D8DEE8", highlightcolor="#315ECA"
        )
        input_entry_box.pack(side="bottom", fill="x", pady=(10, 0))
        entry = tk.Entry(input_entry_box, textvariable=value, show=show or "",
                         relief="flat", bd=0, highlightthickness=0,
                         bg="#151F32", fg="#F2F6FC", insertbackground="#F2F6FC",
                         font=("Malgun Gothic", 10))
        entry.pack(fill="both", expand=True, padx=10, ipady=9)

        available_lines = max(2, min(8, (height - 222) // line_height))
        body, _lines, _lh = self._dialog_text(
            card, prompt_text, max_lines=available_lines, width_chars=64
        )
        body.pack(side="top", fill="both", expand=True, pady=(16, 0))

        window.bind("<Return>", lambda _e: submit())
        window.bind("<Escape>", lambda _e: window.destroy())
        entry.focus_set()
        window.wait_window()
        return result["value"]

    def _tool_dialog(self, title, actions):
        """도구 메뉴의 제목과 버튼 문구에 맞춰 창 크기를 조절합니다."""
        window = tk.Toplevel(self.root)
        self._fade_window_in(window)
        window.title(title)
        window.configure(bg="#0B1220")
        window.transient(self.root)
        window.resizable(False, False)

        title_font = tkfont.Font(family="Malgun Gothic", size=16, weight="bold")
        button_font = tkfont.Font(family="Malgun Gothic", size=10)
        longest_label = max(
            [title_font.measure(str(title))]
            + [button_font.measure(str(label)) for label, _command in actions]
            + [button_font.measure("닫기")]
        )
        screen_w = window.winfo_screenwidth()
        screen_h = window.winfo_screenheight()
        width = min(max(380, longest_label + 88), max(320, screen_w - 48))
        desired_height = 154 + len(actions) * 52
        height = min(desired_height, max(220, screen_h - 72))

        body = tk.Frame(window, bg="#151F32", padx=24, pady=22,
                        highlightthickness=1, highlightbackground="#E5EAF2")
        body.pack(fill="both", expand=True, padx=14, pady=14)
        tk.Label(body, text=title, bg="#151F32", fg="#F2F6FC",
                 font=title_font).pack(anchor="w", pady=(0, 16))
        for label, command in actions:
            ttk.Button(
                body, text=label,
                command=lambda fn=command, w=window: (w.destroy(), fn()),
                style="Accent.TButton"
            ).pack(fill="x", pady=4)
        ttk.Button(body, text="닫기", command=window.destroy).pack(
            fill="x", pady=(12, 0)
        )

        # 고정 추정치가 아닌 실제 위젯 요청 크기로 창 높이를 산정해
        # 마지막 '닫기' 버튼이 창 아래로 밀려나지 않도록 합니다.
        window.update_idletasks()
        required_width = window.winfo_reqwidth() + 8
        required_height = window.winfo_reqheight() + 8
        width = min(max(width, required_width), max(320, screen_w - 48))
        height = min(max(240, required_height), max(220, screen_h - 48))
        x = max(12, (screen_w - width) // 2)
        y = max(12, (screen_h - height) // 2)
        window.geometry(f"{width}x{height}+{x}+{y}")
        window.grab_set()


    def _stat_card(self, parent, title, value, padx=(0, 14)):
        c = self.colors
        card_canvas, card = self._rounded_panel(
            parent, fill=c["surface"], padding=18, radius=20
        )
        card_canvas.pack(side="left", fill="x", expand=True, padx=padx)
        card.configure(padx=2, pady=0)
        tk.Label(
            card, text=title, bg=c["surface"], fg=c["muted"],
            font=("Malgun Gothic", 9)
        ).pack(anchor="w")
        label = tk.Label(
            card, text=value, bg=c["surface"], fg=c["text"],
            font=("Malgun Gothic", 19, "bold")
        )
        label.pack(anchor="w", pady=(7, 0))
        return label

    def _documents(self):
        return sorted(self.vault.index.items(), key=lambda item: item[1]["name"].casefold())

    def _refresh_documents(self):
        if not self.vault or self.tree is None:
            return
        for item in self.tree.get_children():
            self.tree.delete(item)
        total = 0
        for file_id, info in self._documents():
            path = self.vault.docs / (file_id + ".bin")
            size = path.stat().st_size if path.exists() else 0
            total += size
            self.tree.insert("", "end", iid=file_id,
                             values=(info["name"], info["extension"].lstrip(".").upper(),
                                     self._format_size(size)))
        count = len(self.vault.index)
        self.count_label.configure(text=f"{count} file" if count <= 1 else f"{count} files")
        self.size_label.configure(text=self._format_size(total))

    @staticmethod
    def _format_size(size):
        if size < 1024:
            return f"{size:,} B"
        if size < 1024 ** 2:
            return f"{size / 1024:.1f} KB"
        return f"{size / (1024 ** 2):.2f} MB"

    def _toggle_tree_selection(self, event):
        """Ctrl/Shift 없이 클릭할 때마다 해당 문서의 선택 상태를 전환합니다."""
        # 이 핸들러는 기본 Treeview 클릭 동작을 막으므로 전역 이벤트 대신 직접 기록합니다.
        self._on_activity(event)
        file_id = self.tree.identify_row(event.y)
        if not file_id:
            return "break"
        selected = set(self.tree.selection())
        if file_id in selected:
            self.tree.selection_remove(file_id)
        else:
            self.tree.selection_add(file_id)
        self.tree.focus(file_id)
        return "break"

    def _selected_ids(self):
        selected = self.tree.selection()
        if not selected:
            self._show_message("info", "문서 선택", "먼저 문서를 선택하세요.", parent=self.root)
            return []
        return list(selected)

    def _add_document(self):
        paths = filedialog.askopenfilenames(
            title="금고에 추가할 문서 선택",
            filetypes=[("지원 문서", "*.pdf *.docx *.txt *.pptx *.xlsx *.jpg *.jpeg *.png"),
                       ("모든 파일", "*.*")], parent=self.root)
        if not paths:
            return
        added, failed = [], []
        for path in paths:
            source = Path(path)
            if source.suffix.lower() not in EXTENSIONS:
                failed.append(f"{source.name}: 지원하지 않는 형식")
                continue
            before = len(self.vault.index)
            _result, output = self._capture(lambda p=source: self.vault.add_document(p))
            if len(self.vault.index) > before:
                added.append(source.name)
            else:
                failed.append(f"{source.name}: {output or '저장 실패'}")
        self._refresh_documents()
        message = f"문서 {len(added)}개를 추가했습니다."
        if failed:
            message += "\n\n실패:\n" + "\n".join(failed)
        self._show_message("info", "문서 추가", message, parent=self.root)

    def _export_document(self):
        ids = self._selected_ids()
        if ids:
            self._export_document_sequence(ids, 0)

    def _export_document_sequence(self, ids, index):
        if index >= len(ids):
            return
        file_id = ids[index]
        info = self.vault.index.get(file_id)
        if info is None:
            self._show_message("warning", "내보내기 건너뜀",
                "선택한 문서를 찾을 수 없습니다.", parent=self.root)
            return
        ext = info["extension"]
        destination = filedialog.asksaveasfilename(
            title=f"문서 내보내기 ({index + 1}/{len(ids)})",
            initialfile=info["name"], defaultextension=ext,
            confirmoverwrite=True,
            filetypes=[(f"원본 형식 (*{ext})", f"*{ext}"), ("모든 파일", "*.*")],
            parent=self.root)
        if not destination:
            return
        try:
            data = decrypt(self.vault.key,
                (self.vault.docs / (file_id + ".bin")).read_bytes(),
                ("DigitalVault:document:v2:" + file_id).encode())
            atomic_write(Path(destination), data)
            message = (
                f"선택한 문서 {len(ids)}개 중 {index + 1}번째 문서를 내보냈습니다.\n"
                "내보낸 파일은 금고 외부에 암호화되지 않은 상태로 저장됩니다."
            )
            if index + 1 < len(ids):
                message += "\n\n확인을 누르면 다음 문서의 저장 위치를 선택합니다."
            else:
                message += "\n\n선택한 문서의 내보내기가 모두 완료되었습니다."
            self._show_message("info", "내보내기 진행", message, parent=self.root)
        except Exception as error:
            self._show_message("error", "내보내기 실패",
                f"{info['name']}\n\n{error}", parent=self.root)
        if index + 1 < len(ids):
            self._export_document_sequence(ids, index + 1)

    def _open_document(self):
        ids = self._selected_ids()
        if ids:
            self._open_document_sequence(ids, 0)

    def _open_document_sequence(self, ids, index):
        if index >= len(ids):
            return
        file_id = ids[index]
        temp_dir = None
        try:
            info = self.vault.index[file_id]
            data = decrypt(self.vault.key,
                (self.vault.docs / (file_id + ".bin")).read_bytes(),
                ("DigitalVault:document:v2:" + file_id).encode())
            temp_dir = Path(tempfile.mkdtemp(prefix=self.vault.temp_prefix))
            try:
                os.chmod(temp_dir, 0o700)
            except OSError:
                pass
            temp_file = temp_dir / Path(info["name"]).name
            temp_file.write_bytes(data)
            try:
                os.chmod(temp_file, 0o600)
            except OSError:
                pass
            if os.name == "nt":
                os.startfile(str(temp_file))
            else:
                import subprocess
                if sys.platform == "darwin":
                    subprocess.Popen(["open", str(temp_file)])
                else:
                    subprocess.Popen(["xdg-open", str(temp_file)])
            message = (
                f"선택한 문서 {len(ids)}개 중 {index + 1}번째 문서를 열었습니다.\n"
                "문서를 외부 프로그램에서 사용한 뒤 확인을 눌러 주세요."
            )
            if index + 1 < len(ids):
                message += "\n\n확인을 누르면 다음 문서를 엽니다."
            else:
                message += "\n\n선택한 문서를 모두 열었습니다."
            self._show_message("info", "문서 열기 진행", message, parent=self.root)
        except Exception as error:
            self._show_message("error", "문서 열기 실패",
                f"{self.vault.index.get(file_id, {}).get('name', file_id)}\n\n{error}",
                parent=self.root)
        finally:
            if temp_dir is not None:
                shutil.rmtree(temp_dir, ignore_errors=True)
        if index + 1 < len(ids):
            self._open_document_sequence(ids, index + 1)

    def _delete_document(self):
        ids = self._selected_ids()
        if not ids:
            return
        names = [self.vault.index[file_id]["name"] for file_id in ids]
        if not self._ask_yes_no("문서 삭제", f"선택한 문서 {len(ids)}개를 삭제할까요?\n\n"
                + "\n".join(names), parent=self.root):
            return
        for file_id in ids:
            (self.vault.docs / (file_id + ".bin")).unlink(missing_ok=True)
            self.vault.index.pop(file_id, None)
        self.vault.save_index()
        self.vault.log_event("document_deleted")
        self._refresh_documents()

    def _rename_document(self):
        ids = self._selected_ids()
        if not ids:
            return
        if len(ids) > 1:
            self._show_message("warning", "이름 변경",
                "이름 변경은 한 번에 한 문서만 가능합니다.\n문서 하나만 선택한 뒤 다시 시도하세요.",
                parent=self.root)
            return
        file_id = ids[0]
        old = self.vault.index[file_id]["name"]
        new = self._ask_string("이름 변경", "새 파일명을 입력하세요.",
                                     initialvalue=old, parent=self.root)
        if not new:
            return
        if Path(new).name != new:
            self._show_message("error", "이름 확인", "파일명만 입력할 수 있습니다.", parent=self.root)
            return
        ext = self.vault.index[file_id]["extension"]
        if Path(new).suffix.lower() != ext:
            new = Path(new).stem + ext
        if any(key != file_id and value["name"].casefold() == new.casefold()
               for key, value in self.vault.index.items()):
            self._show_message("error", "이름 중복", "같은 이름의 문서가 이미 있습니다.", parent=self.root)
            return
        self.vault.index[file_id]["name"] = new
        self.vault.save_index()
        self.vault.log_event("document_renamed")
        self._refresh_documents()

    def _security_menu(self):
        self._tool_dialog("보안 관리", [
            ("비밀번호 변경", self._change_password),
            ("마스터 키 재발급", self._rotate_key),
            ("복구 키 재발급", self._issue_recovery),
            ("보안 기록", self._show_log),
            ("AI 이상 접근 분석", self._analyze_ai_security),
            ("보안 기록 CSV 내보내기", self._export_security_log),
        ])

    def _change_password(self):
        old = self._ask_string("비밀번호 변경", "현재 비밀번호:", show="●", parent=self.root)
        if old is None:
            return
        if not self.vault.verify_password(old):
            self._show_message(
                "error", "인증 실패", "현재 비밀번호가 올바르지 않습니다.", parent=self.root
            )
            return
        new = self._ask_string("비밀번호 변경", "새 비밀번호 (8자 이상):", show="●", parent=self.root)
        if new is None:
            return
        if len(new) < 8:
            self._show_message("error", "비밀번호 확인", "비밀번호는 8자 이상이어야 합니다.", parent=self.root)
            return
        confirm = self._ask_string("비밀번호 변경", "새 비밀번호 확인:", show="●", parent=self.root)
        if confirm is None:
            return
        if confirm != new:
            self._show_message("error", "비밀번호 확인", "비밀번호가 일치하지 않습니다.", parent=self.root)
            return
        output = self._capture(lambda: self.vault.change_password(old, new))[1]
        if "실패" in output:
            self._show_message("error", "변경 실패", output, parent=self.root)
        else:
            self._show_message("info", "완료", "비밀번호를 변경했습니다.", parent=self.root)

    def _rotate_key(self):
        if not self._ask_yes_no("마스터 키 재발급",
                "마스터 키를 새로 발급하고 모든 문서를 다시 암호화할까요?", parent=self.root):
            return
        password = self._ask_string("재인증", "현재 비밀번호:", show="●", parent=self.root)
        if password is None:
            return
        try:
            new_recovery_key = self.vault.rotate_master_key(password)
            message = "마스터 키를 재발급했습니다."
            if new_recovery_key:
                message += (
                    "\n\n기존 복구 키는 더 이상 사용할 수 없습니다."
                    "\n새 복구 키를 안전한 별도 장소에 보관하세요."
                    "\n\n" + new_recovery_key
                )
            self._show_message("info", "완료", message, parent=self.root)
        except Exception as error:
            self._show_message("error", "재발급 실패", str(error), parent=self.root)

    def _issue_recovery(self):
        password = self._ask_string("복구 키 재발급", "현재 비밀번호를 입력하세요:",
                                          show="●", parent=self.root)
        if password is None:
            return
        try:
            key = self.vault.setup_recovery_key(password)
            self._show_message("info", "복구 키 재발급", "아래 키를 안전한 별도 장소에 보관하세요.\n"
                "이 창을 닫으면 다시 표시되지 않습니다.\n\n" + key, parent=self.root)
        except Exception as error:
            self._show_message("error", "재발급 실패", str(error), parent=self.root)

    def _show_log(self):
        try:
            records, errors, legacy = self.vault._decode_audit_log()
            rows = []
            error_numbers = {number for number, _error in errors}
            valid_records = iter(records)
            for number in range(1, len(records) + len(errors) + 1):
                if number in error_numbers:
                    rows.append((str(number), "-", "읽기 또는 연결 검증 실패", "오류"))
                    continue
                record = next(valid_records)
                rows.append((
                    str(number), record.get("time", ""),
                    self._event_label(record.get("event", "")), "정상"
                ))
            if errors:
                status = "확인 필요"
                detail = f"보안 기록 {len(errors)}건에서 검증 오류가 발견되었습니다."
            elif legacy:
                status = "부분 검증"
                detail = "구형 기록은 암호 인증만 확인했습니다. 신규 기록부터 연결 검증이 적용됩니다."
            else:
                status = "정상"
                detail = "보안 기록의 암호 인증 및 연결 무결성 검증을 통과했습니다."
            self._report_window(
                "보안 기록", status, detail,
                [("전체 기록", str(len(records) + len(errors))),
                 ("정상 기록", str(len(records))), ("오류 기록", str(len(errors)))],
                ("번호", "발생 시각 (UTC)", "이벤트", "상태"), rows,
            )
        except Exception as error:
            self._show_message("error", "보안 기록 조회 실패", str(error), parent=self.root)

    @staticmethod
    def _event_label(event):
        labels = {
            "login_success": "로그인 성공",
            "document_added": "문서 추가",
            "document_opened": "문서 열기",
            "document_deleted": "문서 삭제",
            "document_renamed": "문서 이름 변경",
            "password_changed": "비밀번호 변경",
            "master_key_rotated": "마스터 키 재발급",
            "recovery_key_issued": "복구 키 발급",
            "backup_created": "백업 생성",
            "backup_restored": "백업 복원",
        }
        return labels.get(str(event), str(event))

    def _analyze_ai_security(self):
        """로컬 AI 분석 결과를 표 형태의 전용 UI로 표시합니다."""
        try:
            from ai_security import analyze_security_events
            records, errors, _legacy = self.vault._decode_audit_log()
            if errors:
                self._show_message(
                    "warning", "AI 분석 중단",
                    "보안 기록 검증에 실패했습니다. 먼저 보안 기록을 확인하세요.",
                    parent=self.root,
                )
                return
            report = analyze_security_events(records)
            rows = [
                (self._format_ai_event_time(item["time"]),
                 self._event_label(item["event"]),
                 f'{item["score"]:.4f}', "이상 패턴 후보")
                for item in report.get("anomalies", [])
            ]
            self._report_window(
                "AI 이상 접근 분석",
                "분석 대기" if report["status"] == "insufficient_data" else "분석 완료",
                report["message"] + (
                    "  AI 결과는 공격 확정 판정이 아닌 참고용 이상 패턴 후보입니다."
                    if report["status"] == "analyzed" else ""
                ),
                [("분석 기록", str(report["event_count"])),
                 ("이상 패턴 후보", str(report.get("anomaly_count", 0))),
                 ("분석 모델", "Isolation Forest")],
                ("발생 시각 (UTC)", "이벤트", "이상 점수", "판정"), rows,
            )
        except Exception as error:
            self._show_message("error", "AI 분석 실패", str(error), parent=self.root)

    @staticmethod
    def _format_ai_event_time(value):
        """ISO 형식의 기록 시각을 사람이 읽기 쉬운 UTC 표기로 바꿉니다."""
        try:
            timestamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if timestamp.tzinfo is not None:
                timestamp = timestamp.astimezone(timezone.utc)
            return timestamp.strftime("%Y. %m. %d. %H:%M:%S")
        except (TypeError, ValueError):
            return str(value)

    def _export_security_log(self):
        destination = filedialog.asksaveasfilename(
            title="보안 기록 CSV 저장",
            defaultextension=".csv",
            confirmoverwrite=True,
            filetypes=[("CSV 파일", "*.csv"), ("모든 파일", "*.*")],
            parent=self.root,
        )
        if not destination:
            return
        try:
            count = self.vault.export_security_log(destination)
            self._show_message(
                "info", "내보내기 완료",
                f"보안 기록을 CSV로 저장했습니다.\n포함 기록: {count}건",
                parent=self.root,
            )
        except Exception as error:
            self._show_message("error", "내보내기 실패", str(error), parent=self.root)

    def _backup_menu(self):
        self._tool_dialog("백업 및 복구", [
            ("금고 백업 만들기", self._create_backup),
            ("이 금고에 백업 불러오기", self._merge_backup),
        ])

    def _create_backup(self):
        destination = filedialog.asksaveasfilename(
            title="금고 백업 저장", defaultextension=".zip", confirmoverwrite=True,
            filetypes=[("DigitalVault 백업", "*.zip"), ("모든 파일", "*.*")],
            parent=self.root)
        if not destination:
            return
        target = Path(destination)
        # asksaveasfilename의 기본 덮어쓰기 확인을 사용한다.
        # 확인 후 선택 창이 반환되므로 앱에서 같은 질문을 반복하지 않는다.
        try:
            document_count = len(self.vault.index)
            self.vault.create_backup(target, overwrite=True)
            self._show_message(
                "info", "백업 완료",
                f"백업을 만들었습니다.\n포함 문서: {document_count}개",
                parent=self.root
            )
        except Exception as error:
            self._show_message("error", "백업 실패", str(error), parent=self.root)

    def _show_backup_preview(self, archive, password, preview):
        window = tk.Toplevel(self.root)
        self._fade_window_in(window)
        window.title("백업 복원 미리보기")
        window.configure(bg="#0B1220")
        window.transient(self.root)
        screen_width = window.winfo_screenwidth()
        screen_height = window.winfo_screenheight()
        window_width = min(1000, max(680, screen_width - 80))
        # 문서 수에 맞춰 창 높이를 정해 마지막 행 아래의 불필요한 빈 공간을 줄입니다.
        # 10개를 넘으면 표 내부 스크롤로 나머지 문서를 확인합니다.
        visible_rows = max(1, min(len(preview["documents"]), 10))
        desired_height = 330 + visible_rows * 40
        window_height = min(max(370, desired_height), max(370, screen_height - 100))
        window.geometry(f"{window_width}x{window_height}")
        window.minsize(min(680, screen_width - 40), min(360, screen_height - 60))

        card = tk.Frame(window, bg="#151F32", padx=22, pady=18)
        card.pack(fill="both", expand=True, padx=14, pady=14)
        tk.Label(card, text="백업 복원 미리보기", bg="#151F32", fg="#F2F6FC",
                 font=("Malgun Gothic", 16, "bold")).pack(anchor="w")

        duplicate_count = preview.get("duplicate_count", sum(
            1 for doc in preview["documents"] if doc.get("duplicate_in_backup")
        ))
        summary = (
            f"백업 문서 {preview['document_count']}개  ·  신규 {preview['new_count']}개  ·  "
            f"이름 충돌 {preview['collision_count']}개  ·  백업 내 중복 {duplicate_count}개(복원 제외)\n"
            "이름이 겹치는 문서는 현재 금고의 문서를 유지하고, 백업 내부 중복 문서는 복원하지 않습니다."
        )
        tk.Label(card, text=summary, bg="#151F32", fg="#9AAAC1",
                 font=("Malgun Gothic", 9), justify="left", wraplength=900
                 ).pack(anchor="w", pady=(8, 14))

        source_by_iid = {}
        actions = tk.Frame(card, bg="#151F32")
        actions.pack(side="bottom", fill="x")
        ttk.Button(actions, text="취소", command=window.destroy).pack(
            side="right", padx=(8, 0)
        )
        note = tk.Label(
            card,
            text="복원 적용을 누르면 신규 문서만 추가됩니다. 기존 금고와 이름이 겹치는 문서는 현재 문서를 유지하고, "
                 "백업 내부 중복 문서는 복원 대상에서 제외됩니다.",
            bg="#151F32", fg="#9AAAC1", font=("Malgun Gothic", 8),
            wraplength=900, justify="left"
        )
        note.pack(side="bottom", anchor="w", pady=(12, 8))

        table_frame = tk.Frame(card, bg="#151F32")
        table_frame.pack(fill="both", expand=True, padx=14)
        columns = ("name", "extension", "size", "state", "action")
        tree = ttk.Treeview(
            table_frame, columns=columns, show="headings",
            height=visible_rows
        )
        headings = {
            "name": ("백업 파일명", 280, "w"),
            "extension": ("형식", 80, "center"),
            "size": ("백업 크기", 110, "e"),
            "state": ("비교 결과", 150, "center"),
            "action": ("복원 처리", 150, "center"),
        }
        for column, (label, width, anchor) in headings.items():
            tree.heading(column, text=label)
            tree.column(column, width=width, anchor=anchor,
                        stretch=(column == "name"))
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        # 복원 미리보기 표의 배치는 기존 방식으로 유지합니다.
        tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        for doc in preview["documents"]:
            collision = bool(doc["collision_id"])
            duplicate = bool(doc.get("duplicate_in_backup"))
            state = "백업 내 중복" if duplicate else (
                "이름 충돌" if collision else "신규 문서"
            )
            action = "복원 제외" if duplicate else (
                "기존 문서 유지" if collision else "추가 예정"
            )
            iid = tree.insert("", "end", values=(
                doc["name"], doc["extension"].upper().lstrip("."),
                f"{doc['size']:,} B", state, action,
            ))
            source_by_iid[iid] = doc

        def apply_merge():
            if preview["new_count"] == 0:
                window.destroy()
                self._show_message(
                    "info", "복원할 문서 없음",
                    "복원할 신규 문서가 없습니다.\n현재 금고의 기존 문서는 그대로 유지됩니다.",
                    parent=self.root
                )
                return
            if not self._ask_yes_no(
                "복원 확인",
                f"현재 금고의 기존 문서는 유지하고 신규 문서만 추가합니다.\n"
                f"신규 {preview['new_count']}개, 충돌 {preview['collision_count']}개, "
                f"중복 제외 {duplicate_count}개입니다.\n"
                "계속할까요?",
                parent=window
            ):
                return
            window.destroy()
            self._apply_backup_merge(archive, password)

        ttk.Button(actions, text="복원 적용", style="Accent.TButton",
                   command=apply_merge).pack(side="right")
        window.grab_set()
        window.focus_set()

    def _apply_backup_merge(self, archive, password):
        try:
            current_count = len(self.vault.index)
            count = self.vault.merge_backup(archive, password)
            self._refresh_documents()
            summary = getattr(self.vault, "last_merge_summary", {})
            self._show_message(
                "info", "백업 불러오기 완료",
                f"신규 추가: {summary.get('added', count)}개\n"
                f"기존 문서 교체: {summary.get('replaced', 0)}개\n"
                f"기존 문서 유지: {summary.get('skipped', 0)}개\n"
                f"백업 내 중복 제외: {summary.get('duplicate_skipped', 0)}개\n"
                f"기존 금고 문서 {current_count}개는 보존했습니다.",
                parent=self.root
            )
        except Exception as error:
            self._show_message("error", "백업 불러오기 실패", str(error), parent=self.root)

    def _merge_backup(self):
        archive = filedialog.askopenfilename(
            title="불러올 백업 선택",
            filetypes=[("DigitalVault 백업", "*.zip"), ("모든 파일", "*.*")],
            parent=self.root
        )
        if not archive:
            return
        password = self._ask_string(
            "백업 인증", "백업 당시 금고 비밀번호:", show="●", parent=self.root
        )
        if password is None:
            return
        try:
            preview = self.vault.inspect_backup(archive, password)
            self._show_backup_preview(archive, password, preview)
        except Exception as error:
            self._show_message("error", "백업 검사 실패", str(error), parent=self.root)

    def _integrity_check(self):
        try:
            result, output = self._capture(self.vault.integrity_check)
            rows = []
            for line in output.splitlines():
                line = line.strip()
                if line.startswith("[정상] "):
                    rows.append(("-", line[5:], "정상", "인증 통과"))
                elif line.startswith("[확인 필요] "):
                    rows.append(("-", line[7:], "확인 필요", "복호화 또는 인증 실패"))
                elif line.startswith("[오류] "):
                    rows.append(("-", "금고 메타데이터 / 인덱스", "오류", line[5:]))
            summary = (
                "모든 문서의 암호 인증 검사를 통과했습니다."
                if result else "일부 항목을 확인해야 합니다. 아래 상세 결과를 확인하세요."
            )
            total = sum(1 for row in rows if row[2] == "정상") + sum(
                1 for row in rows if row[2] != "정상"
            )
            failed = sum(1 for row in rows if row[2] != "정상")
            self._report_window(
                "무결성 검사",
                "정상" if result else "확인 필요",
                summary,
                [("검사 항목", str(total)), ("정상", str(total - failed)),
                 ("확인 필요", str(failed))],
                ("번호", "검사 대상", "상태", "검사 결과"), rows,
            )
        except Exception as error:
            self._report_window(
                "무결성 검사", "검사 실패",
                "검사를 완료하지 못했습니다: " + str(error),
                [("상태", "실패")],
                ("번호", "검사 대상", "상태", "검사 결과"), [],
            )

    def _report_window(self, title, status, description, metrics, columns, rows):
        """DigitalVault 스타일의 요약 카드와 정렬 가능한 표를 표시합니다."""
        window = tk.Toplevel(self.root)
        self._fade_window_in(window)
        window.title(title)
        window.configure(bg="#0B1220")
        window.transient(self.root)
        visible_rows = min(max(len(rows), 1), 15)
        # 내용에 필요한 높이만 확보해 표 아래의 불필요한 빈 공간을 줄입니다.
        window_height = min(850, max(350, 250 + visible_rows * 31))
        window.geometry(f"940x{window_height}")
        window.minsize(720, 350)

        header = tk.Frame(window, bg="#151F32", padx=24, pady=18)
        header.pack(fill="x")
        tk.Label(
            header, text=title, bg="#151F32", fg="#F2F6FC",
            font=("Malgun Gothic", 16, "bold")
        ).pack(anchor="w")
        status_color = "#16834A" if status == "정상" or status == "분석 완료" else "#B7791F"
        tk.Label(
            header, text=status, bg="#151F32", fg=status_color,
            font=("Malgun Gothic", 10, "bold")
        ).pack(anchor="w", pady=(5, 0))

        body = tk.Frame(window, bg="#0B1220", padx=20, pady=18)
        body.pack(fill="both", expand=True)
        tk.Label(
            body, text=description, bg="#0B1220", fg="#B7C7DC",
            font=("Malgun Gothic", 9), justify="left", wraplength=850
        ).pack(anchor="w", pady=(0, 14))

        metric_frame = tk.Frame(body, bg="#0B1220")
        metric_frame.pack(fill="x", pady=(0, 16))

        # 카드 사이 간격은 8px, 바깥쪽 여백은 0px로 유지합니다.
        # AI 분석은 앞의 두 카드를 같은 폭으로 두고 모델 카드는 처음 디자인처럼 넓게 확보합니다.
        ai_metrics = title == "AI 이상 접근 분석" and len(metrics) == 3
        if ai_metrics:
            # 카드 자체의 너비를 100 : 100 : 135로 맞추고, 별도 열로 카드 사이 간격 8px를 확보합니다.
            for column, weight in ((0, 100), (2, 100), (4, 135)):
                metric_frame.grid_columnconfigure(
                    column, weight=weight, uniform="ai_metric"
                )
            metric_frame.grid_columnconfigure(1, weight=0, minsize=8)
            metric_frame.grid_columnconfigure(3, weight=0, minsize=8)
        else:
            for index in range(len(metrics)):
                metric_frame.grid_columnconfigure(index, weight=1, uniform="metric")

        for index, (label, value) in enumerate(metrics):
            if ai_metrics:
                card_canvas, card = self._rounded_panel(
                    metric_frame, fill="#151F32", padding=14, radius=18
                )
                card_canvas.grid(row=0, column=index * 2, sticky="nsew")
                card.configure(padx=1, pady=0)
            else:
                cell = tk.Frame(metric_frame, bg="#0B1220")
                cell.grid(row=0, column=index, sticky="nsew", padx=4)
                card_canvas, card = self._rounded_panel(
                    cell, fill="#151F32", padding=14, radius=18
                )
                card_canvas.pack(fill="both", expand=True)
                card.configure(padx=1, pady=0)
            tk.Label(
                card, text=label, bg="#151F32", fg="#9AAAC1",
                font=("Malgun Gothic", 8),
            ).pack(anchor="w")
            tk.Label(
                card, text=value, bg="#151F32", fg="#F2F6FC",
                font=("Segoe UI", 17, "bold"),
            ).pack(anchor="w", pady=(4, 0))

        table_canvas, table_card = self._rounded_panel(
            body, fill="#151F32", padding=12, radius=22
        )
        table_canvas.pack(fill="both", expand=True)
        table_card.configure(padx=0, pady=0)
        style = ttk.Style(window)
        style.configure(
            "Report.Treeview", rowheight=31, font=("Malgun Gothic", 9),
            background="#151F32", fieldbackground="#151F32", foreground="#D8E4F5"
        )
        style.configure(
            "Report.Treeview.Heading", font=("Malgun Gothic", 9, "bold"),
            background="#1C2940", foreground="#D8E4F5", relief="flat"
        )
        style.map("Report.Treeview", background=[("selected", "#203B67")],
                  foreground=[("selected", "#F2F6FC")])
        table = ttk.Treeview(
            table_card, columns=columns, show="headings",
            style="Report.Treeview", height=visible_rows
        )
        ai_report = title == "AI 이상 접근 분석"
        # AI 분석 표는 이벤트 열을 조금 줄이고 판정 열을 조금 넓힙니다.
        widths = [70, 295, 150, 225] if ai_report else [70, 270, 150, 180]
        for index, column in enumerate(columns):
            # 무결성 검사의 검사 대상(파일명)과 AI 분석의 발생 시각은 왼쪽 정렬합니다.
            # 그 외 모든 열은 헤더와 데이터를 중앙 정렬합니다.
            alignment = (
                "w" if (title == "무결성 검사" and index == 1)
                or (ai_report and index == 0) else "center"
            )
            table.heading(column, text=column, anchor=alignment)
            table.column(
                column, width=widths[index] if index < len(widths) else 150,
                minwidth=220 if ai_report and index == 0 else 70,
                anchor=alignment, stretch=True
            )
        for row in rows:
            table.insert("", "end", values=row)
        table.tag_configure("error", foreground="#B42318")
        table.tag_configure("warning", foreground="#B7791F")
        for item_id, row in zip(table.get_children(), rows):
            if any(str(value) in ("오류", "확인 필요", "이상 패턴 후보") for value in row):
                table.item(item_id, tags=("warning",))
        scroll = ttk.Scrollbar(table_card, orient="vertical", command=table.yview)
        table.configure(yscrollcommand=scroll.set)
        table.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        if not rows:
            tk.Label(
                table_card, text="표시할 기록이 없습니다.",
                bg="#151F32", fg="#9AAAC1", font=("Malgun Gothic", 9)
            ).place(relx=0.5, rely=0.5, anchor="center")
        footer = tk.Frame(body, bg="#0B1220")
        footer.pack(fill="x", pady=(12, 0))
        ttk.Button(footer, text="닫기", command=window.destroy).pack(side="right")

    def _vault_info(self):
        total = sum((self.vault.docs / (key + ".bin")).stat().st_size
                    for key in self.vault.index
                    if (self.vault.docs / (key + ".bin")).exists())
        meta = json.loads(self.vault.meta_file.read_text(encoding="utf-8"))
        text = (
            "암호화 방식: AES-256-GCM\n"
            "키 파생 방식: scrypt\n"
            f"포맷 버전: {meta.get('format_version')}\n"
            f"저장 문서: {len(self.vault.index)}개\n"
            f"암호화 용량: {total:,} bytes\n"
            f"복구 키: {'설정됨' if meta.get('recovery_wrapped_key') else '미설정'}\n\n"
            f"저장 위치:\n{self.vault.folder}"
        )
        self._show_message("info", "금고 정보", text, parent=self.root)

    def _text_window(self, title, text):
        window = tk.Toplevel(self.root)
        self._fade_window_in(window)
        window.title(title)
        window.configure(bg="#0B1220")
        window.transient(self.root)
        window.geometry("800x560")
        window.minsize(620, 400)
        header = tk.Frame(window, bg="#151F32", padx=22, pady=16)
        header.pack(fill="x")
        tk.Label(header, text=title, bg="#151F32", fg="#F2F6FC",
                 font=("Malgun Gothic", 15, "bold")).pack(anchor="w")
        frame = tk.Frame(window, bg="#0B1220", padx=16, pady=16)
        frame.pack(fill="both", expand=True)
        widget = tk.Text(frame, wrap="word", font=("Consolas", 10),
                         bg="#151F32", fg="#D8E4F5", insertbackground="#D8E4F5",
                         relief="flat", padx=14, pady=14, spacing1=3)
        widget.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(frame, command=widget.yview)
        scroll.pack(side="right", fill="y")
        widget.configure(yscrollcommand=scroll.set)
        widget.insert("1.0", text or "표시할 내용이 없습니다.")
        widget.configure(state="disabled")

    def _lock(self):
        self._cancel_idle_lock()
        backup_error = None
        if self.vault and self.vault.key is not None:
            try:
                self.vault.create_automatic_backup()
            except Exception as error:
                backup_error = str(error)
            self.vault.lock()
        self.vault = None
        self._clear()
        self._login_screen()
        if backup_error:
            self._show_message(
                "warning", "자동 백업 실패",
                "금고는 잠겼지만 자동 백업을 만들지 못했습니다.\n"
                f"오류: {backup_error}",
                parent=self.root
            )

    def _close(self):
        self._cancel_idle_lock()
        if self.vault and self.vault.key is not None:
            try:
                self.vault.create_automatic_backup()
            except Exception as error:
                self._show_message(
                    "warning", "자동 백업 실패",
                    "금고를 종료하지만 자동 백업을 만들지 못했습니다.\n"
                    f"오류: {error}",
                    parent=self.root
                )
            self.vault.lock()
        self.root.destroy()

    def run(self):
        self.root.mainloop()


def main():
    DigitalVaultApp().run()


if __name__ == "__main__":
    main()
