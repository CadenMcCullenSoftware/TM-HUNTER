"""TM-HUNTER: local SHA-256 IOC scanning and reversible file quarantine."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import uuid
from datetime import datetime, timezone

VERSION = "0.1.0"

def now():
    return datetime.now(timezone.utc).isoformat()

def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()

def regular(path):
    p = Path(path)
    if p.is_symlink() or not stat.S_ISREG(p.stat().st_mode):
        raise ValueError('Expected a regular, non-symlink file')
    return p

def load_iocs(path):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    hashes = data.get('sha256', [])
    if not isinstance(hashes, list) or not hashes:
        raise ValueError('IOC JSON must contain a nonempty sha256 list')
    result = set()
    for h in hashes:
        if not isinstance(h, str) or len(h) != 64 or any(c not in '0123456789abcdefABCDEF' for c in h):
            raise ValueError('Invalid SHA-256 indicator')
        result.add(h.lower())
    return result

def save_json(path, data):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=p.parent, prefix='.tmh-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, p)
    finally:
        if os.path.exists(name): os.unlink(name)

def scan(target, hashes, excluded=None):
    raw = Path(target).expanduser()
    if raw.is_symlink(): raise ValueError('Scan root cannot be a symlink')
    root = raw.resolve(strict=True)
    excluded = Path(excluded).resolve() if excluded else None
    result = {'version': VERSION, 'started': now(), 'root': str(root), 'scanned': 0, 'matches': [], 'errors': []}
    def error(e): result['errors'].append({'path': str(getattr(e, 'filename', root)), 'error': str(e)})
    def paths():
        if root.is_file():
            yield root
        else:
            for base, dirs, names in os.walk(root, followlinks=False, onerror=error):
                dirs[:] = [d for d in dirs if not (Path(base)/d).is_symlink() and not (excluded and (Path(base)/d).resolve().is_relative_to(excluded))]
                for name in names: yield Path(base)/name
    for p in paths():
        try:
            if excluded and p.resolve().is_relative_to(excluded): continue
            regular(p)
            h = digest(p)
            result['scanned'] += 1
            if h in hashes:
                result['matches'].append({'path': str(p), 'sha256': h, 'size': p.stat().st_size})
        except (OSError, ValueError) as e:
            result['errors'].append({'path': str(p), 'error': str(e)})
    result['finished'] = now()
    return result

class Vault:
    def __init__(self, location):
        self.root = Path(location).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
    def audit(self, event):
        event = dict(event, time=now())
        with open(self.root/'audit.jsonl', 'a', encoding='utf-8') as f:
            f.write(json.dumps(event)+'\n')
            f.flush()
            os.fsync(f.fileno())
    def quarantine(self, filename, expected):
        p = regular(Path(filename).expanduser()).resolve(strict=True)
        if p.is_relative_to(self.root): raise ValueError('Cannot quarantine vault contents')
        if digest(p) != expected: raise ValueError('Hash changed or does not match approved indicator')
        before = p.stat()
        ident = uuid.uuid4().hex
        entry = self.root/ident
        entry.mkdir(mode=0o700)
        payload = entry/'payload.bin'
        with open(p, 'rb') as src, open(payload, 'xb') as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        if digest(payload) != expected or digest(p) != expected:
            raise ValueError('File changed during copy; original not removed')
        after = p.stat()
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
            raise ValueError('Source changed; original not removed')
        meta = {'id': ident, 'original': str(p), 'sha256': expected, 'mode': stat.S_IMODE(before.st_mode), 'created': now(), 'status': 'copied'}
        save_json(entry/'record.json', meta)
        self.audit({'action': 'quarantine-copy', 'id': ident, 'path': str(p), 'sha256': expected})
        p.unlink()
        meta['status'] = 'quarantined'
        save_json(entry/'record.json', meta)
        self.audit({'action': 'quarantine', 'id': ident})
        return meta
    def entries(self):
        return [json.loads(p.read_text(encoding='utf-8')) for p in sorted(self.root.glob('*/record.json'))]
    def restore(self, ident):
        if len(ident) != 32 or any(c not in '0123456789abcdef' for c in ident): raise ValueError('Invalid entry ID')
        entry = self.root/ident
        meta = json.loads((entry/'record.json').read_text(encoding='utf-8'))
        if meta['status'] != 'quarantined': raise ValueError('Entry is not quarantined')
        payload = regular(entry/'payload.bin')
        if digest(payload) != meta['sha256']: raise ValueError('Vault hash verification failed')
        dest = Path(meta['original'])
        if not dest.parent.is_dir(): raise ValueError('Original parent directory no longer exists')
        self.audit({'action': 'restore-start', 'id': ident, 'path': str(dest)})
        with open(dest, 'xb') as dst, open(payload, 'rb') as src:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        if digest(dest) != meta['sha256']: raise ValueError('Restored hash mismatch')
        os.chmod(dest, meta['mode'] & 0o777)
        meta['status'] = 'restored'
        meta['restored'] = now()
        save_json(entry/'record.json', meta)
        self.audit({'action': 'restore', 'id': ident})
        return meta

def gui(vault_path):
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    import threading
    import queue
    window = tk.Tk()
    window.title('TM-HUNTER — SHA-256 IOC Response')
    window.geometry('1000x620')
    vault = Vault(vault_path)
    target = tk.StringVar()
    ioc = tk.StringVar()
    report = {}
    messages = queue.Queue()
    matches = {}
    for row, (label, variable, picker) in enumerate([
        ('Scan directory', target, filedialog.askdirectory),
        ('IOC JSON', ioc, filedialog.askopenfilename)]):
        ttk.Label(window, text=label).grid(row=row, column=0, sticky='w', padx=8, pady=8)
        ttk.Entry(window, textvariable=variable, width=90).grid(row=row, column=1, sticky='ew')
        ttk.Button(window, text='Browse', command=lambda v=variable,p=picker: v.set(p())).grid(row=row,column=2,padx=8)
    tree = ttk.Treeview(window, columns=('path','sha256'), show='headings', selectmode='browse')
    tree.heading('path', text='Matched file'); tree.heading('sha256', text='SHA-256')
    tree.column('path', width=480); tree.column('sha256',width=450)
    tree.grid(row=3,column=0,columnspan=3,sticky='nsew',padx=8,pady=8)
    status = tk.StringVar(value='Load operator-supplied hash indicators. Scanning does not alter files.')
    ttk.Label(window,textvariable=status,wraplength=950).grid(row=5,column=0,columnspan=3,sticky='w',padx=8)
    bar = ttk.Frame(window); bar.grid(row=2,column=0,columnspan=3,pady=8)
    def worker(t, indicators):
        try: messages.put(('ok',scan(t, load_iocs(indicators), vault.root)))
        except Exception as e: messages.put(('error',str(e)))
    def start():
        scan_button.configure(state='disabled')
        status.set('Scanning…')
        threading.Thread(target=worker,args=(target.get(),ioc.get()),daemon=True).start()
    def poll():
        nonlocal report
        try:
            kind,data=messages.get_nowait()
            scan_button.configure(state='normal')
            if kind=='error': messagebox.showerror('Scan failed',data); status.set('Scan failed')
            else:
                report=data; matches.clear()
                for item in tree.get_children(): tree.delete(item)
                for match in data['matches']:
                    item=tree.insert('', 'end', values=(match['path'],match['sha256']))
                    matches[item]=match
                status.set(f"Scanned {data['scanned']} files; {len(data['matches'])} matches; {len(data['errors'])} errors. Hash matches are not a complete compromise assessment.")
        except queue.Empty: pass
        window.after(100,poll)
    def quarantine():
        selection=tree.selection()
        if not selection: return
        m=matches[selection[0]]
        if not messagebox.askyesno('Approve quarantine',f"Copy into vault, verify hash, and remove this original?\n{m['path']}\nSHA-256: {m['sha256']}"): return
        try:
            record=vault.quarantine(m['path'],m['sha256'])
            tree.delete(selection[0]); status.set('Quarantined: '+record['id'])
        except Exception as e: messagebox.showerror('Quarantine failed',str(e))
    def export():
        if not report: return
        name=filedialog.asksaveasfilename(defaultextension='.json')
        if name: save_json(name,report)
    def restore_dialog():
        child=tk.Toplevel(window); child.title('Vault — select an entry to restore')
        listing=tk.Listbox(child,width=120); listing.pack(fill='both',expand=True)
        records=vault.entries()
        for r in records: listing.insert('end',f"{r['id']} | {r['status']} | {r['original']}")
        def restore_selected():
            chosen=listing.curselection()
            if not chosen: return
            record=records[chosen[0]]
            if not messagebox.askyesno('Approve restore',f"Restore to {record['original']}? Existing files will not be overwritten."): return
            try: vault.restore(record['id']); child.destroy(); status.set('Restored '+record['id'])
            except Exception as e: messagebox.showerror('Restore failed',str(e))
        ttk.Button(child,text='Restore selected',command=restore_selected).pack()
    scan_button=ttk.Button(bar,text='Scan',command=start); scan_button.pack(side='left',padx=8)
    for title,fn in [('Export report',export),('Quarantine selected',quarantine),('Vault / restore',restore_dialog)]:
        ttk.Button(bar,text=title,command=fn).pack(side='left',padx=8)
    window.columnconfigure(1,weight=1); window.rowconfigure(3,weight=1)
    poll(); window.mainloop()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vault',default=str(Path.home()/'.tm-hunter'/'vault'))
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('gui')
    s=sub.add_parser('scan'); s.add_argument('target'); s.add_argument('--iocs',required=True); s.add_argument('--report',required=True)
    q=sub.add_parser('quarantine'); q.add_argument('file'); q.add_argument('--sha256',required=True); q.add_argument('--approve',action='store_true')
    r=sub.add_parser('restore'); r.add_argument('id'); r.add_argument('--approve',action='store_true')
    sub.add_parser('list')
    args=parser.parse_args()
    try:
        if args.command=='gui': gui(args.vault); return 0
        if args.command=='scan':
            report=scan(args.target,load_iocs(args.iocs),args.vault); save_json(args.report,report)
            print(json.dumps(report,indent=2)); return 2 if report['errors'] else 0
        if args.command in ('quarantine','restore') and not args.approve: parser.error('State-changing operations require --approve')
        vault=Vault(args.vault)
        if args.command=='quarantine': result=vault.quarantine(args.file,args.sha256.lower())
        elif args.command=='restore': result=vault.restore(args.id)
        else: result=vault.entries()
        print(json.dumps(result,indent=2)); return 0
    except (OSError, ValueError, KeyError) as e:
        parser.exit(1,f'Error: {e}\n')

if __name__=='__main__':
    raise SystemExit(main())
