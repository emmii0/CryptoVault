import tkinter as tk
from tkinter import ttk, filedialog, messagebox, font
from pathlib import Path
from queue import Queue, Empty
from threading import Thread
from .core import encrypt_file, decrypt_file, verify_file, encrypt_folder, decrypt_folder, verify_folder, password_hint, VaultError
from .storage import History

class App:
    def __init__(self, root, db_path=None):
        self.root = root
        root.title('CryptoVault')
        self.scale = root.winfo_fpixels('1i') / 96  # pixel sizes below are written for 100% display scaling
        root.geometry(f'{self.px(940)}x{self.px(630)}')
        root.minsize(self.px(820), self.px(600))
        self.history = History(db_path or Path(__file__).resolve().parents[1] / 'data' / 'activity.db')
        self.mode = tk.StringVar(value='Encrypt')
        self.target = tk.StringVar(value='File')
        self.in_label = tk.StringVar(value='Input file')
        self.source = tk.StringVar()
        self.destination = tk.StringVar()
        self.password = tk.StringVar()
        self.confirm = tk.StringVar()
        self.show = tk.BooleanVar(value=False)
        self.theme = tk.StringVar(value='Dark')
        self.status = tk.StringVar(value='Ready. Choose a file you own or have permission to protect.')
        self.hint = tk.StringVar(value='Enter a unique passphrase.')
        self.note = tk.StringVar()
        self.busy = False
        self.queue = Queue()
        self.style = ttk.Style(root)
        self.style.theme_use('clam')
        self.apply_theme()
        self.build()
        self.mode.trace_add('write', self.mode_changed)
        self.target.trace_add('write', self.target_changed)
        self.password.trace_add('write', self.password_changed)
        self.root.protocol('WM_DELETE_WINDOW', self.close)
        self.refresh()
        self.mode_changed()
        self.root.after(100, self.poll)

    def px(self, n):
        return round(n * self.scale)

    def apply_theme(self):
        dark = self.theme.get() == 'Dark'
        bg, panel, border, text, muted, accent, hover, ok, bad = (
            ('#1b1f27','#252b35','#3d4654','#e6e9ee','#a3adba','#2f6cab','#3a7cc0','#7cc49a','#f0918c') if dark else
            ('#f4f5f7','#ffffff','#c5cbd4','#1f2733','#586271','#1f5f9f','#184d82','#1d6b40','#b3261e'))
        family = font.nametofont('TkDefaultFont').actual('family')
        px = self.px
        self.root.configure(bg=bg)
        s = self.style
        s.configure('.', background=bg, foreground=text, font=(family, 10), bordercolor=border, lightcolor=panel, darkcolor=panel,
                    troughcolor=panel, selectbackground=accent, selectforeground='white', focuscolor=text)
        s.configure('Panel.TFrame', background=panel)
        s.configure('Panel.TLabel', background=panel, foreground=muted)
        s.configure('Muted.TLabel', foreground=muted)
        s.configure('Ok.TLabel', foreground=ok)
        s.configure('Bad.TLabel', foreground=bad)
        s.configure('Title.TLabel', font=(family, 18, 'bold'))
        s.configure('Heading.TLabel', font=(family, 13, 'bold'))
        s.configure('Metric.TLabel', background=panel, font=(family, 14, 'bold'))
        s.configure('TButton', padding=(px(12),px(5)), background=panel, foreground=text)
        s.map('TButton', background=[('disabled',bg),('active',border)], foreground=[('disabled',muted)], lightcolor=[], darkcolor=[], bordercolor=[])
        s.configure('Accent.TButton', background=accent, foreground='white', bordercolor=accent, lightcolor=accent, darkcolor=accent, focuscolor='white', padding=(px(22),px(7)), font=(family, 10, 'bold'))
        s.map('Accent.TButton', background=[('disabled',panel),('active',hover)], foreground=[('disabled',muted)])
        s.configure('TEntry', fieldbackground=panel, foreground=text, insertcolor=text, padding=px(6))
        s.map('TEntry', fieldbackground=[('disabled',bg)], foreground=[('disabled',muted)], bordercolor=[('focus',accent)], lightcolor=[('focus',accent)], darkcolor=[('focus',accent)])
        for name in ('TCheckbutton','TRadiobutton'):
            s.configure(name, indicatorsize=px(12), indicatorbackground=panel, indicatorforeground=text, upperbordercolor=muted, lowerbordercolor=muted, indicatormargin=(0,0,px(6),0))
            s.map(name, background=[('active',bg)], foreground=[('disabled',muted)], indicatorbackground=[('disabled',bg)], indicatorforeground=[('selected',hover)])
        s.configure('TNotebook', tabmargins=0)
        s.configure('TNotebook.Tab', background=bg, foreground=muted, padding=(px(14),px(6)), lightcolor=bg, darkcolor=bg)
        s.map('TNotebook.Tab', background=[('selected',panel)], foreground=[('selected',text),('active',text)], lightcolor=[('selected',panel)], padding=[], expand=[])
        s.configure('Treeview', background=panel, fieldbackground=panel, foreground=text, rowheight=px(26))
        s.configure('Treeview.Heading', background=bg, foreground=muted, padding=px(6))
        s.map('Treeview.Heading', background=[('active',panel)])
        s.map('Treeview', background=[('selected',accent)], foreground=[('selected','white')])
        s.configure('Vertical.TScrollbar', background=panel, troughcolor=bg, arrowcolor=muted, arrowsize=px(13))
        s.map('Vertical.TScrollbar', background=[('disabled',bg),('active',border)])
        s.configure('Horizontal.TProgressbar', background=accent, troughcolor=border, lightcolor=accent, darkcolor=accent, thickness=px(6))

    def build(self):
        px=self.px
        shell=ttk.Frame(self.root,padding=px(18)); shell.pack(fill='both',expand=True)
        top=ttk.Frame(shell); top.pack(fill='x',pady=(0,px(12)))
        ttk.Label(top,text='CryptoVault',style='Title.TLabel').pack(side='left')
        ttk.Button(top,text='Switch theme',command=self.toggle_theme).pack(side='right')
        metrics=ttk.Frame(shell,style='Panel.TFrame',padding=(px(14),px(8))); metrics.pack(fill='x',pady=(0,px(14)))
        self.metrics=[]
        for i,label in enumerate(('Encryptions','Decryptions','Integrity checks','Failed operations')):
            metrics.columnconfigure(i,weight=1,uniform='metric')
            cell=ttk.Frame(metrics,style='Panel.TFrame'); cell.grid(row=0,column=i,sticky='w')
            m=ttk.Label(cell,text='0',style='Metric.TLabel'); m.pack(side='left',padx=(0,px(8))); self.metrics.append(m)
            ttk.Label(cell,text=label,style='Panel.TLabel').pack(side='left')
        tabs=ttk.Notebook(shell); tabs.pack(fill='both',expand=True)
        work,hist,about=(ttk.Frame(tabs,padding=px(16)) for _ in range(3))
        tabs.add(work,text='Files and folders'); tabs.add(hist,text='Activity history'); tabs.add(about,text='About')
        work.columnconfigure(0,minsize=px(118)); work.columnconfigure(1,weight=1)
        modes=ttk.Frame(work); modes.grid(row=0,column=0,columnspan=3,sticky='w',pady=(0,px(10)))
        self.controls=[]
        for mode in ('Encrypt','Decrypt','Verify'):
            b=ttk.Radiobutton(modes,text=mode,variable=self.mode,value=mode); b.pack(side='left',padx=(0,px(16))); self.controls.append(b)
        ttk.Label(modes,text='Apply to',style='Muted.TLabel').pack(side='left',padx=(px(24),px(12)))
        for target in ('File','Folder'):
            b=ttk.Radiobutton(modes,text=target,variable=self.target,value=target); b.pack(side='left',padx=(0,px(16))); self.controls.append(b)
        def row(n,label,entry,side=None):
            lab=ttk.Label(work,**label); lab.grid(row=n,column=0,sticky='w',pady=px(4)); entry.grid(row=n,column=1,sticky='ew',padx=px(10),pady=px(4))
            if side: side.grid(row=n,column=2,sticky='ew',pady=px(4))
            return [w for w in (lab,entry,side) if w]
        self.input_entry=ttk.Entry(work,textvariable=self.source); b=ttk.Button(work,text='Browse',command=self.browse)
        row(1,{'textvariable':self.in_label},self.input_entry,b); self.controls+=[self.input_entry,b]
        self.out_entry=ttk.Entry(work,textvariable=self.destination); self.out_button=ttk.Button(work,text='Save as',command=self.save_as)
        self.out_row=row(2,{'text':'Output file'},self.out_entry,self.out_button)
        self.pass_entry=ttk.Entry(work,textvariable=self.password,show='*'); show=ttk.Checkbutton(work,text='Show',variable=self.show,command=self.toggle_password)
        row(3,{'text':'Password'},self.pass_entry,show); self.controls+=[self.pass_entry,show]
        self.confirm_entry=ttk.Entry(work,textvariable=self.confirm,show='*')
        self.strength=ttk.Progressbar(work,maximum=100); self.strength.grid(row=5,column=1,sticky='ew',padx=px(10),pady=(px(6),0))
        self.encrypt_row=row(4,{'text':'Confirm password'},self.confirm_entry)+[self.strength]
        ttk.Label(work,textvariable=self.hint,style='Muted.TLabel').grid(row=6,column=1,columnspan=2,sticky='w',padx=px(10),pady=(px(2),px(8)))
        self.action=ttk.Button(work,text='Encrypt file',style='Accent.TButton',command=self.start); self.action.grid(row=7,column=1,sticky='w',padx=px(10),pady=px(4))
        self.progress=ttk.Progressbar(work,mode='indeterminate'); self.progress.grid(row=8,column=1,sticky='ew',padx=px(10),pady=px(4)); self.progress.grid_remove()
        self.status_label=ttk.Label(work,textvariable=self.status,wraplength=px(730),justify='left'); self.status_label.grid(row=9,column=0,columnspan=3,sticky='w',pady=px(6))
        ttk.Label(work,textvariable=self.note,style='Muted.TLabel',wraplength=px(730),justify='left').grid(row=10,column=0,columnspan=3,sticky='w')
        self.tree=ttk.Treeview(hist,columns=('time','op','status'),show='headings')
        for key,label,w in [('time','Time (UTC)',300),('op','Operation',160),('status','Result',160)]:
            self.tree.heading(key,text=label,anchor='w'); self.tree.column(key,width=px(w),anchor='w')
        self.clear_button=ttk.Button(hist,text='Clear activity history',command=self.clear_history); self.clear_button.pack(side='bottom',anchor='w',pady=(px(10),0))
        scroll=ttk.Scrollbar(hist,orient='vertical',command=self.tree.yview); self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right',fill='y'); self.tree.pack(fill='both',expand=True)
        ttk.Label(about,text='How CryptoVault protects files',style='Heading.TLabel').pack(anchor='w',pady=(0,px(10)))
        ttk.Label(about,text='1. A fresh 16-byte salt and scrypt derive a 256-bit key from your password.\n\n2. AES-256-GCM encrypts with a fresh 12-byte nonce and a 16-byte tag.\n\n3. Decryption authenticates the entire file before saving any plaintext.\n\n4. Verify checks authenticity without creating an output file.\n\n5. Folder mode applies the same encryption to every file in a folder and its subfolders, in place.\n\n6. The activity history records only operation, UTC time and success or failure.\n\nThis is an educational application, not audited production software. It does not protect against a compromised device, weak passwords or exposed originals.',wraplength=px(730),justify='left').pack(anchor='w')

    def toggle_theme(self):
        self.theme.set('Light' if self.theme.get()=='Dark' else 'Dark'); self.apply_theme()
    def toggle_password(self):
        for entry in (self.pass_entry,self.confirm_entry): entry.configure(show='' if self.show.get() else '*')
    def password_changed(self,*_):
        hint,value=password_hint(self.password.get()); self.hint.set(hint if self.mode.get()=='Encrypt' else 'Enter the original encryption password.'); self.strength['value']=value if self.mode.get()=='Encrypt' else 0
    def mode_changed(self,*_):
        mode=self.mode.get(); self.action.configure(text=mode+' '+self.target.get().lower())
        self.confirm.set(''); self.password.set(''); self.suggest_output(); self.update_states(); self.password_changed()
    def target_changed(self,*_):
        self.in_label.set('Input '+self.target.get().lower()); self.source.set(''); self.mode_changed()
    def update_states(self):
        mode,folder=self.mode.get(),self.folder()
        for widgets,visible in ((self.out_row,mode!='Verify' and not folder),(self.encrypt_row,mode=='Encrypt')):
            for w in widgets: w.grid() if visible else w.grid_remove()
        self.note.set(('Checks every .cvault file without changing anything.' if folder else 'Checks the file without creating any output.') if mode=='Verify' else
            ('Works in place: each file becomes name.cvault and the original is removed.' if mode=='Encrypt' else 'Works in place: files get their original names back and the .cvault versions are removed.') if folder else
            'The input file is kept. Existing files are never overwritten.')
        self.note.set(self.note.get()+' Maximum 64 MiB per file.'+(' No password recovery.' if mode=='Encrypt' else ''))
        for c in self.controls: c.configure(state='disabled' if self.busy else 'normal')
        for c in (self.out_entry,self.out_button): c.configure(state='disabled' if self.busy or self.mode.get()=='Verify' or self.folder() else 'normal')
        self.confirm_entry.configure(state='normal' if not self.busy and self.mode.get()=='Encrypt' else 'disabled')
        self.action.configure(state='disabled' if self.busy else 'normal')
        self.clear_button.configure(state='disabled' if self.busy else 'normal')
    def suggest_output(self):
        src=self.source.get(); mode=self.mode.get()
        if not src or mode=='Verify': self.destination.set(''); return
        if self.folder(): self.destination.set(''); return
        p=Path(src)
        self.destination.set(str(p.with_name(p.name+'.cvault' if mode=='Encrypt' else 'restored_'+p.name.removesuffix('.cvault'))))
    def browse(self):
        src=filedialog.askdirectory(parent=self.root,mustexist=True) if self.folder() else filedialog.askopenfilename(parent=self.root)
        if src: self.source.set(src); self.suggest_output()
    def save_as(self):
        name=Path(self.destination.get()).name or ('protected.cvault' if self.mode.get()=='Encrypt' else 'restored_file')
        out=filedialog.asksaveasfilename(parent=self.root,initialfile=name)
        if out: self.destination.set(out)
    def start(self):
        mode,src,dst,pw=self.mode.get(),self.source.get(),self.destination.get(),self.password.get()
        if self.busy: return
        folder=self.folder()
        if not src.strip() or not pw or (mode!='Verify' and not folder and not dst.strip()):
            messagebox.showwarning('Missing information','Select input, output (if required) and password.',parent=self.root); return
        if mode=='Encrypt' and (len(pw)<12 or pw!=self.confirm.get()):
            messagebox.showwarning('Password check','Use 12 or more characters and matching confirmation.',parent=self.root); return
        if folder and mode!='Verify' and not messagebox.askyesno('Confirm in-place '+mode.lower(),f'{mode} every file inside\n{src}\nin place? The '+('originals' if mode=='Encrypt' else '.cvault files')+' will be removed after each file succeeds.'+('\n\nIf you forget this password the files cannot be recovered.' if mode=='Encrypt' else ''),icon='warning',parent=self.root): return
        self.busy=True; self.update_states(); self.status_label.configure(style='TLabel'); self.status.set(mode+' operation in progress...'); self.progress.grid(); self.progress.start(12)
        self.password.set(''); self.confirm.set('')
        def worker():
            try:
                if folder:
                    done,errors=({'Encrypt':encrypt_folder,'Decrypt':decrypt_folder,'Verify':verify_folder}[mode])(src,pw)
                    msg=f'{mode} finished • {done} file(s) succeeded, {len(errors)} skipped/failed.'+(''.join('\n• '+e for e in errors[:3])+(f'\n• ...and {len(errors)-3} more' if len(errors)>3 else '') if errors else '')
                    self.queue.put((mode,not errors,msg)); return
                size=verify_file(src,pw) if mode=='Verify' else (encrypt_file if mode=='Encrypt' else decrypt_file)(src,dst,pw)
                self.queue.put((mode,True,f'{mode} successful • {size:,} original bytes. '+('Authentication valid; no file created.' if mode=='Verify' else 'Saved: '+dst)))
            except (VaultError,OSError,ValueError) as e: self.queue.put((mode,False,str(e)))
            except Exception: self.queue.put((mode,False,'Unexpected error. Check available memory, permissions and dependencies.'))
        Thread(target=worker,daemon=True).start()
    def folder(self): return self.target.get()=='Folder'
    def poll(self):
        try: mode,ok,msg=self.queue.get_nowait()
        except Empty: pass
        else:
            self.busy=False; self.progress.stop(); self.progress.grid_remove(); self.update_states(); self.status_label.configure(style='Ok.TLabel' if ok else 'Bad.TLabel'); self.status.set(msg)
            try: self.history.record(mode,ok); self.refresh()
            except Exception: self.status.set(msg+' (History update failed.)')
        self.root.after(100,self.poll)
    def refresh(self):
        rows=self.history.rows(); self.tree.delete(*self.tree.get_children())
        for at,op,result in rows: self.tree.insert('', 'end',values=(at[:19].replace('T',' '),op,result))
        vals=[sum(op==m and result=='Success' for _,op,result in rows) for m in ('Encrypt','Decrypt','Verify')]+[sum(result=='Failed' for _,_,result in rows)]
        for metric,val in zip(self.metrics,vals): metric.configure(text=str(val))
    def clear_history(self):
        if not self.busy and messagebox.askyesno('Clear history','Delete local activity records? Files are not affected.',parent=self.root):
            self.history.clear(); self.refresh()
    def close(self):
        if self.busy: messagebox.showinfo('Operation running','Allow the current file operation to finish.',parent=self.root)
        else: self.root.destroy()
