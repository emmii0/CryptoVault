import tkinter as tk
from tkinter import ttk, filedialog, messagebox, font
from hashlib import sha256
from pathlib import Path
from queue import Queue, Empty
from threading import Thread
from .core import encrypt_in_place, decrypt_in_place, verify_file, encrypt_folder, decrypt_folder, verify_folder, change_password, change_folder_password, new_recovery_key, password_hint, VaultError
from .storage import History

class App:
    def __init__(self, root, db_path=None):
        self.root = root
        root.title('CryptoVault')
        self.scale = root.winfo_fpixels('1i') / 96  # pixel sizes below are written for 100% display scaling
        root.geometry(f'{self.px(940)}x{self.px(630)}')
        root.minsize(self.px(820), self.px(630))
        self.history = History(db_path or Path(__file__).resolve().parents[1] / 'data' / 'activity.db')
        self.recovery_file = self.history.path.with_name('recovery_public.txt')
        self.recovery_status = tk.StringVar()
        self.mode = tk.StringVar(value='Encrypt')
        self.target = tk.StringVar(value='File')
        self.in_label = tk.StringVar(value='Input file')
        self.source = tk.StringVar()
        self.password = tk.StringVar()
        self.new_password = tk.StringVar()
        self.confirm = tk.StringVar()
        self.pass_label = tk.StringVar(value='Password')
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
        self.new_password.trace_add('write', self.password_changed)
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
        work,recovery,hist,about=(ttk.Frame(tabs,padding=px(16)) for _ in range(4))
        tabs.add(work,text='Files and folders'); tabs.add(recovery,text='Recovery key'); tabs.add(hist,text='Activity history'); tabs.add(about,text='About')
        work.columnconfigure(0,minsize=px(118)); work.columnconfigure(1,weight=1)
        modes=ttk.Frame(work); modes.grid(row=0,column=0,columnspan=3,sticky='w',pady=(0,px(10)))
        self.controls=[]
        for mode in ('Encrypt','Decrypt','Verify','Change password'):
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
        self.pass_entry=ttk.Entry(work,textvariable=self.password,show='*'); show=ttk.Checkbutton(work,text='Show',variable=self.show,command=self.toggle_password)
        row(3,{'textvariable':self.pass_label},self.pass_entry,show); self.controls+=[self.pass_entry,show]
        self.new_entry=ttk.Entry(work,textvariable=self.new_password,show='*')
        self.change_row=row(4,{'text':'New password'},self.new_entry); self.controls.append(self.new_entry)
        self.confirm_entry=ttk.Entry(work,textvariable=self.confirm,show='*')
        self.strength=ttk.Progressbar(work,maximum=100); self.strength.grid(row=6,column=1,sticky='ew',padx=px(10),pady=(px(6),0))
        self.encrypt_row=row(5,{'text':'Confirm password'},self.confirm_entry)+[self.strength]
        ttk.Label(work,textvariable=self.hint,style='Muted.TLabel').grid(row=7,column=1,columnspan=2,sticky='w',padx=px(10),pady=(px(2),px(8)))
        self.action=ttk.Button(work,text='Encrypt file',style='Accent.TButton',command=self.start); self.action.grid(row=8,column=1,sticky='w',padx=px(10),pady=px(4))
        self.progress=ttk.Progressbar(work,mode='indeterminate'); self.progress.grid(row=9,column=1,sticky='ew',padx=px(10),pady=px(4)); self.progress.grid_remove()
        self.status_label=ttk.Label(work,textvariable=self.status,wraplength=px(730),justify='left'); self.status_label.grid(row=10,column=0,columnspan=3,sticky='w',pady=px(6))
        ttk.Label(work,textvariable=self.note,style='Muted.TLabel',wraplength=px(730),justify='left').grid(row=11,column=0,columnspan=3,sticky='w')
        ttk.Label(recovery,text='Recovery key',style='Heading.TLabel').pack(anchor='w',pady=(0,px(10)))
        ttk.Label(recovery,text='A recovery key opens your files if you forget a password. You create it once and keep it somewhere safe. Files you encrypt after that can be opened with either the password or the key.\n\nTo use it, paste the key into the password box when decrypting, verifying or changing a password.\n\nCryptoVault does not keep a copy of the key, and anyone who has it can open your files. Store it on a USB stick or on paper, not next to the encrypted files.',wraplength=px(730),justify='left').pack(anchor='w')
        ttk.Label(recovery,textvariable=self.recovery_status,style='Muted.TLabel',wraplength=px(730),justify='left').pack(anchor='w',pady=px(14))
        self.recovery_button=ttk.Button(recovery,text='Create recovery key',command=self.create_recovery_key); self.recovery_button.pack(anchor='w')
        self.tree=ttk.Treeview(hist,columns=('time','op','status'),show='headings')
        for key,label,w in [('time','Time (UTC)',300),('op','Operation',160),('status','Result',160)]:
            self.tree.heading(key,text=label,anchor='w'); self.tree.column(key,width=px(w),anchor='w')
        self.clear_button=ttk.Button(hist,text='Clear activity history',command=self.clear_history); self.clear_button.pack(side='bottom',anchor='w',pady=(px(10),0))
        scroll=ttk.Scrollbar(hist,orient='vertical',command=self.tree.yview); self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right',fill='y'); self.tree.pack(fill='both',expand=True)
        ttk.Label(about,text='How CryptoVault protects files',style='Heading.TLabel').pack(anchor='w',pady=(0,px(10)))
        ttk.Label(about,text='1. scrypt turns your password and a random salt into a 256-bit key.\n\n2. Every file gets its own random key, which is locked with your password. Changing the password only locks that key again, so it is quick even for large files.\n\n3. AES-256-GCM encrypts the file in 1 MiB pieces, so large files do not need much memory. Changed, missing or reordered pieces are detected.\n\n4. Encryption works in place: the original is removed once its encrypted version is saved.\n\n5. The activity history records only operation, UTC time and success or failure.\n\nThis is an educational application, not audited production software. It does not protect against a compromised device, weak passwords or recovery of deleted originals.',wraplength=px(730),justify='left').pack(anchor='w')

    def toggle_theme(self):
        self.theme.set('Light' if self.theme.get()=='Dark' else 'Dark'); self.apply_theme()
    def toggle_password(self):
        for entry in (self.pass_entry,self.new_entry,self.confirm_entry): entry.configure(show='' if self.show.get() else '*')
    def password_changed(self,*_):
        mode=self.mode.get(); hint,value=password_hint((self.new_password if mode=='Change password' else self.password).get())
        if mode in ('Decrypt','Verify'): hint,value='Enter the encryption password, or paste your recovery key.',0
        self.hint.set(hint); self.strength['value']=value
    def mode_changed(self,*_):
        mode=self.mode.get(); self.action.configure(text=mode if mode=='Change password' else mode+' '+self.target.get().lower()); self.pass_label.set('Current password' if mode=='Change password' else 'Password')
        self.confirm.set(''); self.new_password.set(''); self.password.set(''); self.update_states(); self.password_changed()
    def target_changed(self,*_):
        self.in_label.set('Input '+self.target.get().lower()); self.source.set(''); self.mode_changed()
    def update_states(self):
        mode,folder=self.mode.get(),self.folder()
        for w in self.encrypt_row: w.grid() if mode in ('Encrypt','Change password') else w.grid_remove()
        for w in self.change_row: w.grid() if mode=='Change password' else w.grid_remove()
        key=self.recovery_file.exists()
        self.recovery_status.set(f'Recovery key {self.recovery_id()} is set up.' if key else 'No recovery key has been created yet.')
        self.recovery_button.configure(text='Replace recovery key' if key else 'Create recovery key',state='disabled' if self.busy else 'normal')
        self.note.set('The contents are not encrypted again, so this is quick. You can use your recovery key as the current password.' if mode=='Change password' else ('Checks every .cvault file without changing anything.' if folder else 'Checks the file without changing it.') if mode=='Verify' else
            ('Works in place: each file becomes name.cvault and the original is removed.' if mode=='Encrypt' else 'Works in place: files get their original names back and the .cvault versions are removed.') if folder else
            'Works in place: the file becomes name.cvault and the original is removed.' if mode=='Encrypt' else 'Works in place: the file gets its original name back and the .cvault version is removed.')
        if mode=='Encrypt': self.note.set(self.note.get()+(' Your recovery key can also open it.' if key else ' Without a recovery key, a forgotten password cannot be recovered.'))
        for c in self.controls: c.configure(state='disabled' if self.busy else 'normal')
        self.confirm_entry.configure(state='normal' if not self.busy and mode in ('Encrypt','Change password') else 'disabled')
        self.action.configure(state='disabled' if self.busy else 'normal')
        self.clear_button.configure(state='disabled' if self.busy else 'normal')
    def browse(self):
        src=filedialog.askdirectory(parent=self.root,mustexist=True) if self.folder() else filedialog.askopenfilename(parent=self.root)
        if src: self.source.set(src)
    def start(self):
        mode,src,pw,new=self.mode.get(),self.source.get(),self.password.get(),self.new_password.get()
        if self.busy: return
        folder=self.folder()
        if not src.strip() or not pw:
            messagebox.showwarning('Missing information','Select a file or folder and enter the password.',parent=self.root); return
        chosen=new if mode=='Change password' else pw
        if mode in ('Encrypt','Change password') and (len(chosen)<12 or chosen!=self.confirm.get()):
            messagebox.showwarning('Password check','Use 12 or more characters and matching confirmation.',parent=self.root); return
        recovery=None
        if mode=='Encrypt' and self.recovery_file.exists():
            try: recovery=self.recovery_public()
            except (OSError,ValueError):  # never encrypt without the recovery key the user is counting on
                messagebox.showerror('Recovery key','The saved recovery key setting is damaged. Create a new key in the Recovery key tab.',parent=self.root); return
        if mode in ('Encrypt','Decrypt') and not messagebox.askyesno('Confirm in-place '+mode.lower(),(f'{mode} every file inside\n{src}\nin place? The '+('originals' if mode=='Encrypt' else '.cvault files')+' will be removed after each file succeeds.' if folder else f'{mode}\n{src}\nin place? The '+('original' if mode=='Encrypt' else '.cvault file')+' will be replaced.')+('\n\nIf you forget this password, only your recovery key can open the contents.' if recovery else '\n\nIf you forget this password, there is no way to recover the contents.' if mode=='Encrypt' else ''),icon='warning',parent=self.root): return
        self.busy=True; self.update_states(); self.status_label.configure(style='TLabel'); self.status.set(mode+' in progress... Large files can take several minutes.'); self.progress.grid(); self.progress.start(12)
        self.password.set(''); self.new_password.set(''); self.confirm.set('')
        extra=(recovery,) if mode=='Encrypt' else (new,) if mode=='Change password' else ()
        def worker():
            try:
                if folder:
                    done,errors=({'Encrypt':encrypt_folder,'Decrypt':decrypt_folder,'Verify':verify_folder,'Change password':change_folder_password}[mode])(src,pw,*extra)
                    msg=f'{mode} finished • {done} file(s) succeeded, {len(errors)} skipped/failed.'+(''.join('\n• '+e for e in errors[:3])+(f'\n• ...and {len(errors)-3} more' if len(errors)>3 else '') if errors else '')
                    self.queue.put((mode,not errors,msg)); return
                if mode=='Verify': msg=f'Verify successful • {verify_file(src,pw):,} original bytes. Authentication valid; nothing changed.'
                elif mode=='Change password': change_password(src,pw,new); msg=f'Password changed • {Path(src).name} now opens with the new password.'
                else: msg=f'{mode} successful • {Path(src).name} is now {(encrypt_in_place if mode=="Encrypt" else decrypt_in_place)(src,pw,*extra).name}'
                self.queue.put((mode,True,msg))
            except (VaultError,OSError,ValueError) as e: self.queue.put((mode,False,str(e)))
            except Exception: self.queue.put((mode,False,'Unexpected error. Check available memory, permissions and dependencies.'))
        Thread(target=worker,daemon=True).start()
    def folder(self): return self.target.get()=='Folder'
    def poll(self):
        try: mode,ok,msg=self.queue.get_nowait()
        except Empty: pass
        else:
            self.busy=False; self.progress.stop(); self.progress.grid_remove(); self.update_states(); self.status_label.configure(style='Ok.TLabel' if ok else 'Bad.TLabel'); self.status.set(msg)
            if ok and mode in ('Encrypt','Decrypt') and not self.folder(): self.source.set('')  # that path no longer exists
            try: self.history.record(mode,ok); self.refresh()
            except Exception: self.status.set(msg+' (History update failed.)')
        self.root.after(100,self.poll)
    def refresh(self):
        rows=self.history.rows(); self.tree.delete(*self.tree.get_children())
        for at,op,result in rows: self.tree.insert('', 'end',values=(at[:19].replace('T',' '),op,result))
        vals=[sum(op==m and result=='Success' for _,op,result in rows) for m in ('Encrypt','Decrypt','Verify')]+[sum(result=='Failed' for _,_,result in rows)]
        for metric,val in zip(self.metrics,vals): metric.configure(text=str(val))
    def recovery_public(self):
        public=bytes.fromhex(self.recovery_file.read_text(encoding='ascii'))
        if len(public)!=32: raise ValueError('damaged recovery setting')
        return public
    def recovery_id(self):
        try: return sha256(self.recovery_public()).hexdigest()[:8].upper()
        except (OSError,ValueError): return '(damaged)'
    def create_recovery_key(self):
        if self.recovery_file.exists() and not messagebox.askyesno('Replace recovery key','Files you already encrypted will still need the old key, so keep it. Only files encrypted from now on will use the new key. Continue?',icon='warning',parent=self.root): return
        key,public=new_recovery_key(); name=sha256(public).hexdigest()[:8].upper()
        path=filedialog.asksaveasfilename(parent=self.root,title='Save the recovery key',initialfile=f'CryptoVault recovery key {name}.txt',defaultextension='.txt',filetypes=[('Text file','*.txt')])
        if not path: return
        try:
            with open(path,'x',encoding='utf-8') as f:  # 'x': never overwrite an older recovery key
                f.write(f'CryptoVault recovery key {name}\n\n{key}\n\nAnyone who has this key can open your encrypted files. Keep it somewhere safe, away from those files.\n')
            self.recovery_file.write_text(public.hex(),encoding='ascii')
        except FileExistsError: messagebox.showerror('Recovery key','That file already exists. Choose a new filename.',parent=self.root); return
        except OSError as e: messagebox.showerror('Recovery key',f'The recovery key was not set up: {e}',parent=self.root); return
        self.update_states()
        messagebox.showinfo('Recovery key',f'Recovery key {name} was saved to\n{path}\n\nMove it to a USB stick or print it. Do not leave it in a folder you are going to encrypt.',parent=self.root)
    def clear_history(self):
        if not self.busy and messagebox.askyesno('Clear history','Delete local activity records? Files are not affected.',parent=self.root):
            self.history.clear(); self.refresh()
    def close(self):
        if self.busy: messagebox.showinfo('Operation running','Allow the current file operation to finish.',parent=self.root)
        else: self.root.destroy()
