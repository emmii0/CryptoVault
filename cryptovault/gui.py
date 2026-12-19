import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
from queue import Queue, Empty
from threading import Thread
from .core import encrypt_file, decrypt_file, verify_file, encrypt_folder, decrypt_folder, verify_folder, password_hint, VaultError
from .storage import History

class App:
    def __init__(self, root, db_path=None):
        self.root = root
        root.title('CryptoVault | Secure file laboratory')
        root.geometry('1060x750')
        root.minsize(850, 690)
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

    def apply_theme(self):
        dark = self.theme.get() == 'Dark'
        bg, panel, text, muted, field = ('#10182c','#1d2942','#f0f4ff','#aab8cf','#263551') if dark else ('#eef2f9','#ffffff','#182640','#536580','#ffffff')
        self.root.configure(bg=bg)
        s = self.style
        s.configure('.', background=bg, foreground=text, font=('TkDefaultFont', 10))
        s.configure('TFrame', background=bg)
        s.configure('Panel.TFrame', background=panel)
        s.configure('TLabel', background=bg, foreground=text)
        s.configure('Panel.TLabel', background=panel, foreground=text)
        s.configure('Muted.TLabel', background=bg, foreground=muted)
        s.configure('Title.TLabel', font=('TkDefaultFont', 25, 'bold'), foreground=text)
        s.configure('Metric.TLabel', background=panel, foreground='#8d86ff' if dark else '#5346b8', font=('TkDefaultFont',22,'bold'))
        s.configure('TButton', padding=8, background=panel, foreground=text)
        s.map('TButton', background=[('active', '#425475')], foreground=[('active', '#ffffff')])
        s.configure('Accent.TButton', background='#6458d9', foreground='white', padding=10, font=('TkDefaultFont', 11, 'bold'))
        s.map('Accent.TButton', background=[('active','#5145bc'),('disabled','#646b80')])
        s.configure('TEntry', fieldbackground=field, foreground=text, insertcolor=text, padding=6)
        s.map('TEntry', fieldbackground=[('disabled',bg),('readonly',field)], foreground=[('disabled',muted),('readonly',text)])
        s.configure('TCheckbutton', background=bg, foreground=text)
        s.configure('TRadiobutton', background=bg, foreground=text)
        for name in ('TCheckbutton','TRadiobutton'):
            s.map(name, background=[('active',bg)], foreground=[('active',text)])
        s.configure('TNotebook', background=bg, borderwidth=0)
        s.configure('TNotebook.Tab', background=panel, foreground=text, padding=(15,8))
        s.map('TNotebook.Tab', background=[('selected','#6458d9')], foreground=[('selected','white')])
        s.configure('Treeview', background=panel, fieldbackground=panel, foreground=text, rowheight=28)
        s.configure('Treeview.Heading', background=field, foreground=text, padding=7)
        s.map('Treeview', background=[('selected','#6458d9')], foreground=[('selected','white')])
        s.configure('Horizontal.TProgressbar', background='#6458d9', troughcolor=field)

    def build(self):
        shell = ttk.Frame(self.root, padding=22); shell.pack(fill='both', expand=True)
        top = ttk.Frame(shell); top.pack(fill='x')
        ttk.Label(top,text='CRYPTOVAULT',style='Title.TLabel').pack(side='left')
        ttk.Button(top,text='Switch theme',command=self.toggle_theme).pack(side='right')
        ttk.Label(shell,text='FILE SECURITY LAB   /   AES-256-GCM   /   Eesha Imran • SP24-BCS-095',style='Muted.TLabel').pack(anchor='w',pady=(0,14))
        metrics=ttk.Frame(shell); metrics.pack(fill='x',pady=(0,14))
        self.metrics=[]
        for i,label in enumerate(('Successful encryptions','Successful decryptions','Integrity checks','Failed operations')):
            metrics.columnconfigure(i,weight=1,uniform='metric')
            panel=ttk.Frame(metrics,style='Panel.TFrame',padding=12); panel.grid(row=0,column=i,sticky='nsew',padx=(0,8) if i<3 else 0)
            ttk.Label(panel,text=label,style='Panel.TLabel').pack(anchor='w')
            m=ttk.Label(panel,text='0',style='Metric.TLabel'); m.pack(anchor='w'); self.metrics.append(m)
        tabs=ttk.Notebook(shell); tabs.pack(fill='both',expand=True)
        work=ttk.Frame(tabs,padding=16); hist=ttk.Frame(tabs,padding=12); about=ttk.Frame(tabs,padding=18)
        tabs.add(work,text='File operations'); tabs.add(hist,text='Activity history'); tabs.add(about,text='About & security')
        work.columnconfigure(1,weight=1)
        modes=ttk.Frame(work); modes.grid(row=0,column=0,columnspan=3,sticky='w',pady=(0,12))
        self.controls=[]
        for mode in ('Encrypt','Decrypt','Verify'):
            b=ttk.Radiobutton(modes,text=mode,variable=self.mode,value=mode); b.pack(side='left',padx=(0,18)); self.controls.append(b)
        ttk.Label(modes,text='|   Target:',style='Muted.TLabel').pack(side='left',padx=(0,12))
        for target in ('File','Folder'):
            b=ttk.Radiobutton(modes,text=target,variable=self.target,value=target); b.pack(side='left',padx=(0,18)); self.controls.append(b)
        ttk.Label(work,textvariable=self.in_label).grid(row=1,column=0,sticky='w',pady=6)
        self.input_entry=ttk.Entry(work,textvariable=self.source); self.input_entry.grid(row=1,column=1,sticky='ew',padx=10); self.controls.append(self.input_entry)
        b=ttk.Button(work,text='Browse',command=self.browse); b.grid(row=1,column=2,sticky='ew'); self.controls.append(b)
        ttk.Label(work,text='Output file').grid(row=2,column=0,sticky='w',pady=6)
        self.out_entry=ttk.Entry(work,textvariable=self.destination); self.out_entry.grid(row=2,column=1,sticky='ew',padx=10)
        self.out_button=ttk.Button(work,text='Save as',command=self.save_as); self.out_button.grid(row=2,column=2,sticky='ew')
        ttk.Label(work,text='Password').grid(row=3,column=0,sticky='w',pady=6)
        self.pass_entry=ttk.Entry(work,textvariable=self.password,show='*'); self.pass_entry.grid(row=3,column=1,sticky='ew',padx=10); self.controls.append(self.pass_entry)
        show=ttk.Checkbutton(work,text='Show',variable=self.show,command=self.toggle_password); show.grid(row=3,column=2,sticky='w'); self.controls.append(show)
        ttk.Label(work,text='Confirm password').grid(row=4,column=0,sticky='w',pady=6)
        self.confirm_entry=ttk.Entry(work,textvariable=self.confirm,show='*'); self.confirm_entry.grid(row=4,column=1,sticky='ew',padx=10)
        self.strength=ttk.Progressbar(work,maximum=100); self.strength.grid(row=5,column=1,sticky='ew',padx=10,pady=(10,2))
        ttk.Label(work,textvariable=self.hint,style='Muted.TLabel',wraplength=600).grid(row=6,column=1,columnspan=2,sticky='w',padx=10,pady=(0,12))
        self.action=ttk.Button(work,text='Encrypt file',style='Accent.TButton',command=self.start); self.action.grid(row=7,column=1,sticky='ew',padx=10,pady=4)
        self.progress=ttk.Progressbar(work,mode='indeterminate'); self.progress.grid(row=8,column=1,sticky='ew',padx=10,pady=5)
        ttk.Label(work,textvariable=self.status,wraplength=750,justify='left').grid(row=9,column=0,columnspan=3,sticky='w',pady=8)
        ttk.Label(work,text='File mode keeps the original and writes a separate output. Folder mode works IN PLACE: every file becomes name.cvault\n(or back again) and the originals are removed. Any file type works; maximum 64 MiB per file. There is no password recovery.',style='Muted.TLabel',wraplength=780).grid(row=10,column=0,columnspan=3,sticky='w',pady=6)
        self.tree=ttk.Treeview(hist,columns=('time','op','status'),show='headings')
        for key,label,w in [('time','Time (UTC)',300),('op','Operation',160),('status','Result',160)]:
            self.tree.heading(key,text=label); self.tree.column(key,width=w,anchor='w')
        scroll=ttk.Scrollbar(hist,orient='vertical',command=self.tree.yview); self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right',fill='y'); self.tree.pack(fill='both',expand=True)
        self.clear_button=ttk.Button(hist,text='Clear activity history',command=self.clear_history); self.clear_button.pack(anchor='w',pady=8)
        ttk.Label(about,text='How CryptoVault protects files',font=('TkDefaultFont',17,'bold')).pack(anchor='w',pady=(0,14))
        ttk.Label(about,text='1. A fresh 16-byte salt and scrypt derive a 256-bit key.\n\n2. AES-GCM encrypts with a fresh 12-byte nonce and a 16-byte tag.\n\n3. Decryption authenticates the entire file before saving any plaintext.\n\n4. Verify checks authenticity without creating an output file.\n\n4b. Folder mode applies the same per-file encryption to every file in a folder and its subfolders, in place.\n\n5. SQLite records only operation, UTC time and success/failure.\n\nThis is an educational application, not audited production software.\nIt does not protect against a compromised device, weak passwords or exposed originals.',wraplength=780,justify='left').pack(anchor='w')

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
        for c in self.controls: c.configure(state='disabled' if self.busy else 'normal')
        for c in (self.out_entry,self.out_button): c.configure(state='disabled' if self.busy or self.mode.get()=='Verify' or self.folder() else 'normal')
        self.confirm_entry.configure(state='normal' if not self.busy and self.mode.get()=='Encrypt' else 'disabled')
        self.action.configure(state='disabled' if self.busy else 'normal')
        self.clear_button.configure(state='disabled' if self.busy else 'normal')
    def suggest_output(self):
        src=self.source.get(); mode=self.mode.get()
        if not src or mode=='Verify': self.destination.set(''); return
        if self.folder(): self.destination.set('(in place: files inside the folder are replaced)'); return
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
        self.busy=True; self.update_states(); self.status.set(mode+' operation in progress...'); self.progress.start(12)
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
            self.busy=False; self.progress.stop(); self.progress.configure(value=0); self.update_states(); self.status.set(msg)
            try: self.history.record(mode,ok); self.refresh()
            except Exception: self.status.set(msg+' (History update failed.)')
        self.root.after(100,self.poll)
    def refresh(self):
        rows=self.history.rows(); self.tree.delete(*self.tree.get_children())
        for row in rows: self.tree.insert('', 'end',values=row)
        vals=[sum(op==m and result=='Success' for _,op,result in rows) for m in ('Encrypt','Decrypt','Verify')]+[sum(result=='Failed' for _,_,result in rows)]
        for metric,val in zip(self.metrics,vals): metric.configure(text=str(val))
    def clear_history(self):
        if not self.busy and messagebox.askyesno('Clear history','Delete local activity records? Files are not affected.',parent=self.root):
            self.history.clear(); self.refresh()
    def close(self):
        if self.busy: messagebox.showinfo('Operation running','Allow the current file operation to finish.',parent=self.root)
        else: self.root.destroy()
