"""TM-HUNTER: SHA-256 IOC scanning, approved quarantine and restore."""
import argparse
from tm_platform_policy import require_linux_mutation
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import uuid
from datetime import datetime, timezone

def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            h.update(block)
    return h.hexdigest()

def regular(path):
    p = Path(path).expanduser()
    if p.is_symlink() or not stat.S_ISREG(p.stat().st_mode):
        raise ValueError('Expected a regular non-symlink file')
    return p.resolve(strict=True)

def save(path, data):
    path.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')

def indicators(path):
    values = json.loads(Path(path).read_text(encoding='utf-8')).get('sha256')
    if not isinstance(values, list) or not values:
        raise ValueError('Supply a nonempty sha256 array')
    for value in values:
        if not isinstance(value, str) or len(value) != 64 or any(c not in '0123456789abcdefABCDEF' for c in value):
            raise ValueError('Invalid SHA-256 indicator')
    return {v.lower() for v in values}

def scan(target, hashes, vault):
    raw = Path(target).expanduser()
    if raw.is_symlink():
        raise ValueError('Scan root cannot be a symlink')
    root = raw.resolve(strict=True)
    excluded = Path(vault).expanduser().resolve()
    result = {'root': str(root), 'scanned': 0, 'matches': [], 'errors': []}
    def error(exc):
        result['errors'].append(str(exc))
    def paths():
        if root.is_file():
            yield root
        else:
            for base, dirs, names in os.walk(root, followlinks=False, onerror=error):
                dirs[:] = [d for d in dirs if not (Path(base)/d).is_symlink() and not (Path(base)/d).resolve().is_relative_to(excluded)]
                for name in names:
                    yield Path(base)/name
    for path in paths():
        try:
            if path.resolve().is_relative_to(excluded):
                continue
            p = regular(path)
            h = digest(p)
            result['scanned'] += 1
            if h in hashes:
                result['matches'].append({'path': str(p), 'sha256': h})
        except (OSError, ValueError) as exc:
            result['errors'].append({'path': str(path), 'error': str(exc)})
    return result

class Vault:
    def __init__(self, location):
        self.root = Path(location).expanduser().resolve()
    def audit(self, action, ident):
        require_linux_mutation()
        with open(self.root/'audit.jsonl', 'a', encoding='utf-8') as stream:
            stream.write(json.dumps({'time': datetime.now(timezone.utc).isoformat(), 'action': action, 'id': ident}) + '\n')
            stream.flush()
            os.fsync(stream.fileno())
    def quarantine(self, filename, expected):
        require_linux_mutation()
        path = regular(filename)
        expected = expected.lower()
        if path.is_relative_to(self.root):
            raise ValueError('Cannot quarantine vault contents')
        if digest(path) != expected:
            raise ValueError('Hash mismatch; original unchanged')
        before = path.stat()
        ident = uuid.uuid4().hex
        entry = self.root/ident
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        entry.mkdir(mode=0o700)
        payload = entry/'payload.bin'
        with open(path, 'rb') as src, open(payload, 'xb') as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        after = path.stat()
        if digest(payload) != expected or digest(path) != expected or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
            raise ValueError('Source changed; original not removed')
        record = {'id': ident, 'original': str(path), 'sha256': expected, 'mode': stat.S_IMODE(before.st_mode), 'status': 'copied'}
        save(entry/'record.json', record)
        self.audit('copy-verified', ident)
        path.unlink()
        record['status'] = 'quarantined'
        save(entry/'record.json', record)
        self.audit('quarantine', ident)
        return record
    def entries(self):
        return [json.loads(p.read_text(encoding='utf-8')) for p in sorted(self.root.glob('*/record.json'))]
    def restore(self, ident):
        require_linux_mutation()
        if len(ident) != 32 or any(c not in '0123456789abcdef' for c in ident):
            raise ValueError('Invalid entry ID')
        entry = self.root/ident
        record = json.loads((entry/'record.json').read_text(encoding='utf-8'))
        if record['status'] != 'quarantined':
            raise ValueError('Entry is not quarantined')
        payload = regular(entry/'payload.bin')
        if digest(payload) != record['sha256']:
            raise ValueError('Vault hash verification failed')
        destination = Path(record['original'])
        self.audit('restore-start', ident)
        with open(destination, 'xb') as dst, open(payload, 'rb') as src:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        if digest(destination) != record['sha256']:
            raise ValueError('Restored file hash mismatch')
        os.chmod(destination, record['mode'] & 0o777)
        record['status'] = 'restored'
        save(entry/'record.json', record)
        self.audit('restore', ident)
        return record

def gui(vault_path):
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    import threading
    import queue
    window = tk.Tk()
    window.title('TM-HUNTER')
    window.geometry('1000x600')
    vault = Vault(vault_path)
    target, ioc = tk.StringVar(), tk.StringVar()
    messages = queue.Queue()
    state = {'report': None, 'matches': {}}
    for row, (label, variable, picker) in enumerate([('Directory', target, filedialog.askdirectory), ('IOC JSON', ioc, filedialog.askopenfilename)]):
        ttk.Label(window, text=label).grid(row=row, column=0)
        ttk.Entry(window, textvariable=variable, width=90).grid(row=row, column=1, sticky='ew')
        ttk.Button(window, text='Browse', command=lambda v=variable, p=picker: v.set(p())).grid(row=row, column=2)
    tree = ttk.Treeview(window, columns=('path', 'sha256'), show='headings', selectmode='browse')
    for column in ('path', 'sha256'):
        tree.heading(column, text=column)
        tree.column(column, width=450)
    tree.grid(row=3, column=0, columnspan=3, sticky='nsew')
    status = tk.StringVar(value='Scanning is read-only. Quarantine requires confirmation.')
    ttk.Label(window, textvariable=status, wraplength=950).grid(row=4, column=0, columnspan=3)
    bar = ttk.Frame(window)
    bar.grid(row=2, column=0, columnspan=3)
    def worker(directory, source):
        try:
            messages.put(('ok', scan(directory, indicators(source), vault.root)))
        except Exception as exc:
            messages.put(('error', str(exc)))
    def start():
        scan_button.configure(state='disabled')
        status.set('Scanning...')
        threading.Thread(target=worker, args=(target.get(), ioc.get()), daemon=True).start()
    def poll():
        try:
            kind, data = messages.get_nowait()
            scan_button.configure(state='normal')
            if kind == 'error':
                messagebox.showerror('Scan failed', data)
                status.set('Scan failed')
            else:
                state['report'] = data
                state['matches'].clear()
                for item in tree.get_children():
                    tree.delete(item)
                for match in data['matches']:
                    item = tree.insert('', 'end', values=(match['path'], match['sha256']))
                    state['matches'][item] = match
                status.set(f"Scanned {data['scanned']} files; {len(data['matches'])} matches; {len(data['errors'])} errors")
        except queue.Empty:
            pass
        window.after(100, poll)
    def quarantine():
        chosen = tree.selection()
        if not chosen:
            return
        match = state['matches'][chosen[0]]
        if not messagebox.askyesno('Approve quarantine', 'Copy, verify, then remove original?\n' + match['path'] + '\n' + match['sha256']):
            return
        try:
            record = vault.quarantine(match['path'], match['sha256'])
            tree.delete(chosen[0])
            status.set('Quarantined: ' + record['id'])
        except Exception as exc:
            messagebox.showerror('Quarantine failed', str(exc))
    def export():
        if state['report'] is not None:
            name = filedialog.asksaveasfilename(defaultextension='.json')
            if name:
                try:
                    save(Path(name), state['report'])
                except Exception as exc:
                    messagebox.showerror('Export failed', str(exc))
    def restore_dialog():
        try:
            records = vault.entries()
        except Exception as exc:
            messagebox.showerror('Vault failed', str(exc))
            return
        child = tk.Toplevel(window)
        child.title('Vault / restore')
        listing = tk.Listbox(child, width=120)
        listing.pack(fill='both', expand=True)
        for record in records:
            listing.insert('end', f"{record['id']} | {record['status']} | {record['original']}")
        def restore():
            selected = listing.curselection()
            if not selected:
                return
            record = records[selected[0]]
            if not messagebox.askyesno('Approve restoration', 'Restore to ' + record['original'] + '?'):
                return
            try:
                vault.restore(record['id'])
                child.destroy()
                status.set('Restored: ' + record['id'])
            except Exception as exc:
                messagebox.showerror('Restore failed', str(exc))
        ttk.Button(child, text='Restore selected', command=restore).pack()
    scan_button = ttk.Button(bar, text='Scan', command=start)
    scan_button.pack(side='left', padx=8)
    for label, action in [('Export report', export), ('Quarantine selected', quarantine), ('Vault / restore', restore_dialog)]:
        ttk.Button(bar, text=label, command=action).pack(side='left', padx=8)
    window.columnconfigure(1, weight=1)
    window.rowconfigure(3, weight=1)
    poll()
    window.mainloop()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vault', default=str(Path.home()/'.tm-hunter'/'vault'))
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('gui')
    s = sub.add_parser('scan')
    s.add_argument('target'); s.add_argument('--iocs', required=True); s.add_argument('--report', required=True)
    q = sub.add_parser('quarantine')
    q.add_argument('file'); q.add_argument('--sha256', required=True); q.add_argument('--approve', action='store_true')
    r = sub.add_parser('restore')
    r.add_argument('id'); r.add_argument('--approve', action='store_true')
    sub.add_parser('list')
    args = parser.parse_args()
    try:
        if args.command == 'gui':
            gui(args.vault)
            return 0
        if args.command == 'scan':
            result = scan(args.target, indicators(args.iocs), args.vault)
            save(Path(args.report), result)
            print(json.dumps(result, indent=2))
            return 2 if result['errors'] else 0
        if args.command in ('quarantine', 'restore') and not args.approve:
            parser.error('State-changing operations require --approve')
        if args.command in ('quarantine', 'restore'):
            require_linux_mutation()
        vault = Vault(args.vault)
        if args.command == 'quarantine':
            result = vault.quarantine(args.file, args.sha256)
        elif args.command == 'restore':
            result = vault.restore(args.id)
        else:
            result = vault.entries()
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, f'Error: {exc}\n')

if __name__ == '__main__':
    raise SystemExit(main())
