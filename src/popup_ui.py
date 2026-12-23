"""Tk desktop layout, icons and reusable rounded ttk styles."""
import tkinter as tk
from tkinter import ttk
from popup_art import POPUP_ART
from popup_fast import WATCH_SCOPES


def popup_theme(root):
    if hasattr(root, "popup_images"):
        return root.popup_images
    art = root.popup_images = {key: tk.PhotoImage(master=root, data=value) for key, value in POPUP_ART.items()}
    root.iconphoto(True, art["logo"])
    style = ttk.Style(root)
    style.theme_use("clam")
    ink, muted, teal, sky = "#182F40", "#637889", "#087F72", "#F1F5F8"
    root.configure(background=sky)
    font = "Microsoft YaHei UI"
    root.option_add("*TCombobox*Listbox.font", (font, -14))
    root.option_add("*TCombobox*Listbox.selectBackground", teal)
    root.option_add("*TCombobox*Listbox.selectForeground", "white")
    style.configure(".", font=(font, -14), foreground=ink, background="#FFFFFF",
                    selectbackground="#CBEEE7", selectforeground=ink, focuscolor=teal)
    for name, bg in (("Shell", sky), ("Canvas", "#FFFFFF"), ("Mint", "#E3F5F1"), ("Filter", "#F7F9FB")):
        style.configure(name+".TFrame", background=bg)
    for name, size, color, bg, weight in (
        ("Brand", 22, ink, "white", "bold"), ("Title", 18, ink, "white", "bold"),
        ("Head", 14, ink, "white", "bold"), ("Faint", 13, muted, "white", "normal"),
        ("Quiet", 14, muted, "white", "normal"), ("Green", 13, teal, "white", "bold"),
        ("State", 13, muted, sky, "normal"), ("Tip", 13, "#306760", "#E3F5F1", "normal"),
        ("Shortcut", 16, "#135D55", "#E3F5F1", "bold"), ("Key", 15, "#155E54", "#FFFFFF", "bold"),
        ("Input", 14, "#8293A2", "#F7F9FB", "normal"),
    ):
        style.configure(name+".TLabel", font=(font, -size, weight), background=bg, foreground=color)

    def tile(name, image, border, *states):
        style.element_create(name, "image", art[image], *states, border=border, padding=0,
                             width=1,height=1, sticky="nsew")

    for key, name, color, size, weight, pad in (
        ("plain", "TButton", "#2D4559", 14, "normal", (12, 8)),
        ("quiet", "Quiet.TButton", teal, 14, "bold", (13, 8)),
        ("danger", "Danger.TButton", "#B3394C", 14, "normal", (12, 8)),
        ("primary", "Primary.TButton", "white", 15, "bold", (16, 11)),
    ):
        element = key+".surface"
        tile(element, key+"0", 12, ("disabled", art["disabled"]), ("pressed", art[key+"2"]),
             ("active", art[key+"1"]), ("focus", art[key+"3"]))
        style.layout(name, [(element, {"sticky": "nsew", "children": [
            ("Button.padding", {"sticky": "nsew", "children": [
                ("Button.label", {"sticky": "nsew"})
            ]})]})])
        style.configure(name, font=(font, -size, weight), anchor="center", width=0, padding=pad,
                        foreground=color, relief="flat", borderwidth=0)
        style.map(name, foreground=[("disabled", "#8A99A5"), ("!disabled", color)],
                  background=[("!disabled", "white")])
    for name, base, bg in (("Card","card",sky),("Shortcut","shortcut",sky),
                           ("Filter","entry","white"),("Keycap","keycap","#E3F5F1")):
        tile(name+".surface", base, 17)
        style.layout(name+".TFrame", [(name+".surface", {"sticky":"nsew"})])
        style.configure(name+".TFrame", background=bg)
    for label, image, color in (("Badge","stage",muted),("Online","live",teal)):
        tile(label+".surface", image, 12)
        style.layout(label+".TLabel", [(label+".surface", {"sticky":"nsew", "children":[
            ("Label.padding", {"sticky":"nsew", "children":[("Label.label", {"sticky":"nsew"})]})]})])
        style.configure(label+".TLabel", foreground=color, anchor="center",
                        font=(font,-13,"bold"), padding=(11,4))

    style.element_create("Switch.indicator", "image", art["checkoff"],
                         ("disabled", "selected", art["checkmute"]), ("disabled", art["checkidle"]),
                         ("selected", art["checkon"]), ("active", art["checkhover"]), ("focus", art["checkhover"]))
    style.layout("TCheckbutton", [("Switch.indicator", {"side":"left","sticky":"w"}),
                                  ("Checkbutton.label", {"side":"left","sticky":"w"})])
    for name, bg in (("TCheckbutton", "#FFFFFF"), ("Shell.TCheckbutton", sky)):
        style.configure(name, background=bg, foreground="#3C5266", font=(font, -13))
        style.map(name, background=[("active",bg),("disabled",bg)],
                  foreground=[("disabled","#96A5B1"),("active",teal)])
    style.configure("TEntry", padding=(8, 6), bordercolor="#CDDCE5", lightcolor="white", darkcolor="white")
    style.configure("Filter.TEntry", padding=0, borderwidth=0, fieldbackground="#F7F9FB",
                    background="#F7F9FB", relief="flat")
    style.layout("Filter.TEntry", [("Entry.textarea", {"sticky":"nsew"})])
    tile("Rounded.field", "field", 10, ("focus",art["focusfield"]), ("disabled", art["disabled"]))
    style.element_create("Rounded.downarrow","image",art["arrow"])
    style.layout("TCombobox", [("Rounded.field",{"sticky":"nsew","children":[
        ("Combobox.padding",{"sticky":"nsew","children":[
            ("Rounded.downarrow",{"side":"right","sticky":"e"}),
            ("Combobox.textarea",{"sticky":"nsew"})]})]})])
    style.configure("TCombobox", padding=(12,8), relief="flat", font=(font,-14), arrowsize=14)
    style.map("TCombobox", selectbackground=[("readonly","#FFFFFF")],
              selectforeground=[("readonly",ink)], foreground=[("disabled", muted)])
    style.configure("TLabelframe", bordercolor="#D7E3EB", relief="solid", borderwidth=1)
    style.configure("TLabelframe.Label", font=(font,-15,"bold"), foreground=teal)
    style.configure("Treeview", rowheight=37, borderwidth=0, relief="flat", indent=0,
                    background="white", fieldbackground="white", foreground="#2D4659", font=(font,-14))
    style.layout("Treeview", [("Treeview.treearea", {"sticky":"nsew"})])
    style.map("Treeview", background=[("selected","#CFEEE7")], foreground=[("selected","#075F56")])
    style.configure("Treeview.Heading", foreground="#597184", font=(font,-13,"bold"),
                    background="#F0F5F8", relief="flat", padding=(3,8), borderwidth=0)
    style.layout("Treeview.Heading", [("Treeheading.cell", {"sticky":"nsew"}),
        ("Treeheading.padding", {"sticky":"nsew","children":[("Treeheading.text", {"sticky":"nsew"})]})])
    style.map("Treeview.Heading", background=[("active","#EAF1F5")])
    style.configure("Vertical.TScrollbar", background="#D2DEE5", troughcolor="#F6F8FA", width=9,
                    lightcolor="#D2DEE5", darkcolor="#D2DEE5", bordercolor="#F6F8FA", arrowsize=10)
    style.layout("Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {"sticky":"ns","children":[
        ("Vertical.Scrollbar.thumb", {"expand":1,"sticky":"nsew"})]})])
    return art


def popup_button(parent, title, command, icon=None, style="TButton", **options):
    if icon:
        options.update(image=parent._root().popup_images[icon], compound="left")
        title = "  " + title
    return ttk.Button(parent, text=title, command=command, style=style, cursor="hand2", **options)


def popup_line(parent, margin=0):
    tk.Frame(parent, height=1, background="#E6EDF1").pack(fill="x", pady=margin)


def build_desktop(app):
    root = app.root
    art = app.art = popup_theme(root)
    root.title("弹窗控制工具")
    root.geometry(f"{min(root.winfo_screenwidth()-28,1140)}x{min(root.winfo_screenheight()-86,742)}")
    root.minsize(962, 642)
    app.status = tk.StringVar()
    app.mobile_status = tk.StringVar()
    app.guard_status = tk.StringVar(value="运行拦截未启用。")
    app.watching_text = tk.StringVar(value="在左侧选择一个窗口")
    app.path_text = tk.StringVar()
    app.count_label = tk.StringVar()
    app.record_label = tk.StringVar(value="  弹窗记录")
    app.shortcut_title = tk.StringVar(value="  快捷呼出")
    app.shortcut_label = tk.StringVar(value="全屏遮挡时按下组合键，临时置顶工具并选中原前台窗口。")
    app.search = tk.StringVar()
    app.untitled = tk.BooleanVar()
    app.only_popups = tk.BooleanVar()
    app.topmost = tk.BooleanVar()
    app.startup_enabled = tk.BooleanVar()
    app.watch_mode = tk.StringVar(value="隐藏窗口")
    app.watch_scope = tk.StringVar(value=next(iter(WATCH_SCOPES)))
    app.watch_mute = tk.BooleanVar()
    app.rule_hint = tk.StringVar(value=WATCH_SCOPES[app.watch_scope.get()])
    app.watch_scope.trace_add("write", lambda *_: app.rule_hint.set(WATCH_SCOPES.get(app.watch_scope.get(), "")))

    header = ttk.Frame(root, padding=(23,13))
    header.pack(fill="x")
    ttk.Label(header,image=art["logo"]).pack(side="left")
    ttk.Label(header,text="弹窗控制",style="Brand.TLabel").pack(side="left",padx=(12,18))
    tk.Frame(header,background="#E1E9EE",width=1,height=21).pack(side="left")
    ttk.Label(header, text="  窗口检测中 · 管理员" if app.is_admin else "  窗口检测中", image=art["ready"], compound="left",
              style="Green.TLabel").pack(side="left",padx=16)
    for title, command, icon, style in (
        ("收进托盘", app.background, "tray", "Quiet.TButton"),
        ("手机查看", app.open_mobile, "phone", "TButton"),
        ("功能说明", app.show_help, "help", "TButton"),
        ("隐私与限制", app.open_privacy, "lock", "TButton"),
    ):
        popup_button(header,title,command,icon,style).pack(side="right",padx=(8,0))
    popup_line(root)
    footer = ttk.Frame(root,style="Shell.TFrame",padding=(22,9,22,13))
    footer.pack(side="bottom",fill="x")
    app.daily_label=tk.StringVar(root,value="每日日志")
    popup_button(footer,"每日日志",app.open_daily,style="Quiet.TButton",
                 textvariable=app.daily_label,padding=(11,4)).pack(side="left",padx=(0,12))
    for title, state, command in (("登录 Windows 后自启", app.startup_enabled, app.toggle_startup),
                                  ("工具置顶", app.topmost, app.toggle_topmost)):
        ttk.Checkbutton(footer,text=title,variable=state,command=command, style="Shell.TCheckbutton",
                        cursor="hand2").pack(side="right",padx=(16,0))
    ttk.Label(footer,textvariable=app.status,style="State.TLabel",width=1).pack(side="left",fill="x",expand=True)
    app.notice = ttk.Frame(root,style="Shell.TFrame",padding=(22,5,22,0))
    app.notice_text = tk.StringVar()
    ttk.Label(app.notice,textvariable=app.notice_text,style="State.TLabel",width=1).pack(fill="x")
    def show_notice(*_):
        notes = []
        if app.guard_target:
            notes.append(app.guard_status.get())
        if app.mobile_status.get():
            notes.append(app.mobile_status.get())
        app.notice_text.set("    ·    ".join(notes))
        if notes:
            app.notice.pack(side="bottom",fill="x",before=app.middle)
        else:
            app.notice.pack_forget()
    app.guard_status.trace_add("write",show_notice)
    app.mobile_status.trace_add("write",show_notice)

    middle = app.middle = ttk.Frame(root,style="Shell.TFrame",padding=(18,16,18,0))
    middle.pack(fill="both",expand=True)
    right = ttk.Frame(middle,style="Shell.TFrame",width=300)
    right.pack(side="right",fill="y",padx=(14,0))
    right.pack_propagate(False)
    left = ttk.Frame(middle,style="Card.TFrame",padding=(18,16))
    left.pack(side="left",fill="both",expand=True)
    title = ttk.Frame(left)
    title.pack(fill="x")
    ttk.Label(title,text="桌面窗口",style="Title.TLabel").pack(side="left")
    ttk.Label(title,textvariable=app.count_label,style="Quiet.TLabel").pack(side="left",padx=10)
    popup_button(title,"出声应用",app.open_audio_trace,"audio").pack(side="right")
    popup_button(title,"",app.open_popup_log,"time", textvariable=app.record_label).pack(side="right",padx=8)
    filters = ttk.Frame(left)
    filters.pack(fill="x",pady=(14,12))
    popup_button(filters,"刷新",app.refresh,"refresh").pack(side="right")
    for text, variable, fn in (("显示无标题",app.untitled,app.refresh),("只看弹窗",app.only_popups,app.render_rows)):
        ttk.Checkbutton(filters,text=text,variable=variable,command=fn,cursor="hand2").pack(side="right",padx=(0,12))
    search = ttk.Frame(filters,style="Filter.TFrame",padding=(11,8))
    search.pack(side="left",fill="x",expand=True,padx=(0,14))
    ttk.Label(search,image=art["search"],style="Input.TLabel").pack(side="left",padx=(0,8))
    entry = app.search_input = ttk.Entry(search,textvariable=app.search,style="Filter.TEntry",
                                        width=10,font=("Microsoft YaHei UI",-14))
    entry.pack(side="left",fill="both",expand=True)
    placeholder = ttk.Label(entry,text="搜索窗口标题、进程或 PID",style="Input.TLabel",cursor="xterm")
    placeholder.bind("<Button-1>", lambda _: entry.focus_set())
    def hint(*_):
        if app.search.get() or root.focus_get() == entry:
            placeholder.place_forget()
        else:
            placeholder.place(x=0,rely=0.5,anchor="w")
    entry.bind("<FocusIn>",hint)
    entry.bind("<FocusOut>",hint)
    entry.bind("<Escape>",lambda _: app.search.set(""))
    root.bind("<Control-f>",lambda _: entry.focus_set())
    app.search.trace_add("write",hint)
    app.search.trace_add("write",app.render_rows)
    hint()
    tools = ttk.Frame(left)
    tools.pack(side="bottom",fill="x")
    popup_line(tools, (10,8))
    path = ttk.Frame(tools)
    path.pack(fill="x",pady=(0,8))
    ttk.Label(path,image=art["folder"]).pack(side="left",padx=(0,6))
    ttk.Label(path,textvariable=app.path_text,style="Faint.TLabel",width=1).pack(side="left",fill="x",expand=True)
    popup_button(path,"复制路径",app.copy_selected_path,"copy",padding=(9,4)).pack(side="right")
    first = ttk.Frame(tools)
    first.pack(fill="x")
    second = ttk.Frame(tools)
    second.pack(fill="x",pady=(8,0))
    actions = [(text, lambda mode=text: app.control_window(mode))
               for text in ("隐藏窗口","最小化窗口","取消置顶")]
    actions.extend([("恢复窗口",app.show),("请求关闭",app.request_close),("结束进程",app.end)])
    for index, (text, action) in enumerate(actions):
        first.columnconfigure(index, weight=1,uniform="actions")
        popup_button(first,text,action,style="Danger.TButton" if action == app.end else "TButton",
                     padding=(3,8)).grid(row=0,column=index,sticky="ew",padx=(0 if not index else 6,0))
    for index, (attribute,title,action,icon) in enumerate((
        ("mute_button","静音",lambda:app.audio(True),"silent"),
        ("unmute_button","解除静音",lambda:app.audio(False),"sound"),
        ("audit_button","检查来源",app.audit,"file"), ("tcp_button","联网线索",app.open_connections,"globe"),
        ("safety_button","网络与应急",app.safety,"lock"))):
        second.columnconfigure(index,weight=1)
        button = popup_button(second,title,action,icon,padding=(5,8))
        button.grid(row=0,column=index,sticky="ew",padx=(0 if not index else 6,0))
        setattr(app,attribute,button)

    table = ttk.Frame(left)
    table.pack(fill="both",expand=True)
    tree = app.tree = ttk.Treeview(table,columns=("title","process","pid","state"),
                                   selectmode="browse",height=4,show="tree headings")
    tree.column("#0",width=34,stretch=False,minwidth=30)
    for key,label,width,minimum,stretch in (("title","窗口标题",290,137,True),("process","进程",156,93,True),
                                           ("pid","PID",68,54,False),("state","窗口状态",113,90,False)):
        tree.heading(key,text=label,anchor="w")
        tree.column(key, width=width,minwidth=minimum,stretch=stretch,anchor="w")
    tree.tag_configure("popup", foreground="#B3364A", background="#FFF0F2")
    tree.tag_configure("held", foreground="#0A7567", background="#EAFAF5")
    tree.tag_configure("even",background="#F8FAFC")
    scroll = ttk.Scrollbar(table,orient="vertical",command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right",fill="y")
    tree.pack(side="left",fill="both",expand=True)
    tree.bind("<<TreeviewSelect>>",app.update_details)
    app.empty = ttk.Label(table,text="没有符合条件的窗口",style="Quiet.TLabel")

    tip = ttk.Frame(right,style="Shortcut.TFrame",padding=(18,14))
    tip.pack(side="bottom",fill="x",pady=(13,0))
    ttk.Label(tip,textvariable=app.shortcut_title,image=art["keyboard"],compound="left",
              style="Shortcut.TLabel").pack(anchor="w")
    keys = ttk.Frame(tip,style="Mint.TFrame")
    keys.pack(anchor="w",pady=(9,7))
    for i, text in enumerate(("Ctrl", "Alt", "F10")):
        if i:
            ttk.Label(keys,text="+",style="Tip.TLabel").pack(side="left",padx=8)
        frame = ttk.Frame(keys,style="Keycap.TFrame",padding=(12,4))
        frame.pack(side="left")
        ttk.Label(frame,text=text,style="Key.TLabel").pack()
    details = ttk.Label(tip,textvariable=app.shortcut_label,style="Tip.TLabel",wraplength=260,justify="left")
    details.pack(anchor="w")
    rules = ttk.Frame(right,style="Card.TFrame",padding=(18,17))
    rules.pack(fill="both",expand=True)
    line = ttk.Frame(rules)
    line.pack(fill="x")
    ttk.Label(line,text="  持续拦截",image=art["options"],compound="left",style="Title.TLabel").pack(side="left")
    app.rule_badge = ttk.Label(line,text="未开启",style="Badge.TLabel")
    app.rule_badge.pack(side="right")
    ttk.Label(rules,textvariable=app.watching_text,style="Quiet.TLabel",width=1).pack(fill="x",pady=(7,2))
    app.action_bar = ttk.Frame(rules)
    app.action_bar.pack(side="bottom",fill="x",pady=(8,0))
    app.start_button = popup_button(app.action_bar,"开始拦截",app.watch,"protect","Primary.TButton")
    app.start_button.pack(fill="x")
    app.stop_button = popup_button(app.action_bar,"停止并恢复窗口",app.stop_watch,"stop","Danger.TButton",
                                   padding=(12,11), state="disabled")
    ttk.Label(rules,text="拦截范围",style="Head.TLabel").pack(anchor="w",pady=(13,6))
    app.scope_box = ttk.Combobox(rules,textvariable=app.watch_scope,values=tuple(WATCH_SCOPES),
                                 font=("Microsoft YaHei UI",-14),state="readonly")
    app.scope_box.pack(fill="x")
    ttk.Label(rules,textvariable=app.rule_hint,style="Faint.TLabel",wraplength=257,justify="left").pack(
        anchor="w",pady=(6,0))
    ttk.Label(rules,text="处理方式",style="Head.TLabel").pack(anchor="w",pady=(12,6))
    app.mode_box = ttk.Combobox(rules,textvariable=app.watch_mode,state="readonly",font=("Microsoft YaHei UI",-14),
                                values=("隐藏窗口","最小化窗口","取消置顶","保持窗口原样"))
    app.mode_box.pack(fill="x")
    app.mute_check = ttk.Checkbutton(rules,text="同时持续静音该进程",variable=app.watch_mute,cursor="hand2")
    app.mute_check.pack(anchor="w",pady=(12,0))
    def compact(event):
        if event.widget is not right:
            return
        if event.height < 553:
            details.pack_forget()
            tip.configure(padding=(18,10))
            keys.pack_configure(pady=(6,0))
            rules.configure(padding=(18,12))
        else:
            if not details.winfo_manager():
                details.pack(anchor="w")
            tip.configure(padding=(18,14))
            keys.pack_configure(pady=(9,7))
            rules.configure(padding=(18,17))
    right.bind("<Configure>",compact)


class PopupPrompts:
    """Modal prompts share the application's controls. Native file choosers stay native."""
    def choose_close(self, root, on_tray, on_exit):
        """Handle the main close request without nesting another event loop."""
        active = getattr(root, "_popup_prompt", None)
        if active and active.winfo_exists():
            active.lift()
            return
        art = popup_theme(root)
        previous = root.focus_get()
        dialog = tk.Toplevel(root)
        dialog.withdraw()
        dialog.title("关闭弹窗控制工具")
        dialog.resizable(False, False)
        dialog.transient(root)
        if root.attributes("-topmost"):
            dialog.attributes("-topmost", True)
        body = ttk.Frame(dialog, padding=(24, 21, 24, 20))
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="要继续在后台运行吗？", style="Title.TLabel").pack(anchor="w")
        for icon, title, note in (
            ("tray", "收进托盘", "继续运行当前任务，双击托盘图标可返回。"),
            ("stop", "退出程序", "停止监控和手机共享，关闭工具。"),
        ):
            row = ttk.Frame(body)
            row.pack(fill="x", pady=(16 if icon == "tray" else 10, 0))
            ttk.Label(row, image=art[icon]).pack(side="left")
            ttk.Label(row, text=title, style="Head.TLabel").pack(side="left", padx=(8, 14))
            ttk.Label(row, text=note, style="Quiet.TLabel").pack(side="left")
        popup_line(body, 18)
        buttons = ttk.Frame(body)
        buttons.pack(fill="x")

        def finish(action=None):
            if root._popup_prompt is not dialog:
                return "break"
            root._popup_prompt = None
            dialog.grab_release()
            dialog.destroy()
            if action:
                action()
            elif previous and previous.winfo_exists():
                previous.focus_set()
            else:
                root.focus_set()
            return "break"

        tray = popup_button(buttons, "收进托盘", lambda: finish(on_tray), style="Primary.TButton", padding=(18, 9))
        leave = popup_button(buttons, "退出程序", lambda: finish(on_exit), style="Danger.TButton", padding=(18, 9))
        cancel = popup_button(buttons, "取消", finish, padding=(16, 9))
        cancel.pack(side="left")
        tray.pack(side="right")
        leave.pack(side="right", padx=(0, 10))
        dialog.bind("<Escape>", lambda _: finish())
        def activate(event):
            event.widget.invoke()
            return "break"
        for button in (tray, leave, cancel):
            button.bind("<Return>", activate)
        dialog.protocol("WM_DELETE_WINDOW", finish)

        def clear_prompt(event):
            if event.widget is dialog and getattr(root, "_popup_prompt", None) is dialog:
                root._popup_prompt = None

        dialog.bind("<Destroy>", clear_prompt)
        root._popup_prompt = dialog
        try:
            dialog.update_idletasks()
            w, h = max(450, dialog.winfo_reqwidth()), dialog.winfo_reqheight()
            x = root.winfo_rootx() + (root.winfo_width() - w) // 2
            y = root.winfo_rooty() + (root.winfo_height() - h) // 2
            dialog.geometry(f"{w}x{h}+{x}+{y}")
            dialog.deiconify()
            dialog.lift()
            dialog.grab_set()
            tray.focus_set()
        except tk.TclError:
            if dialog.winfo_exists():
                dialog.destroy()
            raise

    def _ask(self, title, message, parent, action, *, cancel=True, danger=False):
        root = parent._root()
        popup_theme(root)
        existing = getattr(root,"_popup_prompt",None)
        if existing and existing.winfo_exists():
            existing.lift()
            return False
        dialog = tk.Toplevel(parent)
        dialog.withdraw()
        dialog.title(title)
        dialog.resizable(False,False)
        if parent.winfo_viewable():
            dialog.transient(parent)
        if parent.attributes("-topmost"):
            dialog.attributes("-topmost",True)
        body = ttk.Frame(dialog,padding=22)
        body.pack(fill="both",expand=True)
        ttk.Label(body,text=title,style="Title.TLabel").pack(anchor="w")
        message = str(message)
        if len(message)>450:
            content = tk.Text(body,width=54,height=10,wrap="word",relief="flat",font=("Microsoft YaHei UI",-14))
            content.insert("1.0",message)
            content.configure(state="disabled")
        else:
            content = ttk.Label(body,text=message,wraplength=425,justify="left")
        content.pack(anchor="w",pady=(14,20))
        result = False
        def finish(ok):
            nonlocal result
            result = ok
            if dialog.winfo_exists():
                dialog.grab_release()
                dialog.destroy()
            return "break"
        buttons = ttk.Frame(body)
        buttons.pack(fill="x")
        yes = popup_button(buttons,action,lambda:finish(True),style="Danger.TButton" if danger else "Primary.TButton",
                           padding=(20,8))
        yes.pack(side="right")
        focus = yes
        if cancel:
            no = popup_button(buttons,"取消",lambda:finish(False),padding=(20,8))
            no.pack(side="right",padx=(0,8))
            focus = no if danger else yes
        dialog.bind("<Escape>",lambda _:finish(False))
        dialog.bind("<Return>",lambda _:finish(dialog.focus_get() == yes))
        dialog.protocol("WM_DELETE_WINDOW",lambda:finish(False))
        dialog.update_idletasks()
        w, h = max(420,dialog.winfo_reqwidth()), dialog.winfo_reqheight()
        x = parent.winfo_rootx() + (parent.winfo_width()-w)//2
        y = parent.winfo_rooty() + (parent.winfo_height()-h)//2
        dialog.geometry(f"{w}x{h}+{max(0,x)}+{max(0,y)}")
        root._popup_prompt = dialog
        try:
            dialog.deiconify()
            dialog.lift()
            focus.focus_set()
            dialog.grab_set()
            parent.wait_window(dialog)
        finally:
            root._popup_prompt = None
            try:
                if dialog.winfo_exists():
                    dialog.grab_release()
                    dialog.destroy()
            except tk.TclError:
                pass
        return result

    def askokcancel(self,title,message,*,parent):
        return self._ask(title,message,parent,"开始拦截")

    def askyesno(self,title,message,*,parent,default="no"):
        return self._ask(title,message,parent,"确认",danger=True)

    def showinfo(self,title,message,*,parent):
        return self._ask(title,message,parent,"知道了",cancel=False)

    showerror = showinfo


messagebox = PopupPrompts()
