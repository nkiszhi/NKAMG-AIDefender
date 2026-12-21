"""Windows upload UI, packaged with the shared encrypted API client."""
import hashlib
import json
from pathlib import Path
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import uuid

if not getattr(sys, 'frozen', False):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Vue/public'))

from aidefender_client import AIDefenderClient, ApiError


ACTIVE = {'queued', 'running', 'pending_schedule'}
STATUS = {'queued': '排队中', 'pending_schedule': '排队中', 'running': '检测中',
          'completed': '已完成', 'failed': '失败', 'cancelled': '已取消',
          'partial_failure': '部分完成', 'uploading': '等待补传', 'needs_review': '待核对'}


class UploadWindow:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.busy = False
        self.paths = []
        self.folder = None
        self.result = None
        self.batch_id = None
        self.worker = None
        self.base = tk.StringVar(value='http://10.134.45.4:9528/api-backend')
        self.key = tk.StringVar()
        self.mode = tk.StringVar(value='single')
        self.selection = tk.StringVar(value='请选择文件')
        self.status = tk.StringVar(value='就绪')
        self.identifier = tk.StringVar()
        root.title('AIDefender 样本上传客户端')
        root.geometry('850x650')
        root.minsize(720, 560)
        style = ttk.Style(root)
        style.theme_use('clam')
        style.configure('.', font=('Microsoft YaHei UI', 10))
        frame = ttk.Frame(root, padding=22)
        frame.pack(fill='both', expand=True)
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(9, weight=1)
        ttk.Label(frame, text='AIDefender 样本上传', font=('Microsoft YaHei UI', 18, 'bold')).grid(row=0, column=0, columnspan=3, sticky='w', pady=(0, 18))
        ttk.Label(frame, text='服务地址').grid(row=1, column=0, sticky='w', pady=6)
        ttk.Entry(frame, textvariable=self.base).grid(row=1, column=1, columnspan=2, sticky='ew', padx=(12, 0))
        ttk.Label(frame, text='API Key').grid(row=2, column=0, sticky='w', pady=6)
        self.key_entry = ttk.Entry(frame, textvariable=self.key, show='●')
        self.key_entry.grid(row=2, column=1, sticky='ew', padx=12)
        self.show_key = tk.BooleanVar()
        ttk.Checkbutton(frame, text='显示', variable=self.show_key, command=lambda: self.key_entry.configure(show='' if self.show_key.get() else '●')).grid(row=2, column=2)
        modes = ttk.Frame(frame)
        modes.grid(row=3, column=0, columnspan=3, sticky='w', pady=12)
        self.controls = []
        for label, value in [('单文件上传', 'single'), ('批量上传（高级用户 / 管理员）', 'batch')]:
            control = ttk.Radiobutton(modes, text=label, value=value, variable=self.mode, command=self.reset_selection)
            control.pack(side='left', padx=(0, 20))
            self.controls.append(control)
        choices = ttk.Frame(frame)
        choices.grid(row=4, column=0, columnspan=3, sticky='w')
        self.add_button(choices, '选择文件', self.choose_files)
        self.add_button(choices, '选择文件夹', self.choose_folder)
        ttk.Label(frame, textvariable=self.selection, wraplength=740).grid(row=5, column=0, columnspan=3, sticky='w', pady=12)
        ttk.Label(frame, text='每文件最多50 MiB，每批最多100个。Key仅保存在本次运行内存中。').grid(row=6, column=0, columnspan=3, sticky='w')
        actions = ttk.Frame(frame)
        actions.grid(row=7, column=0, columnspan=3, sticky='w', pady=14)
        self.add_button(actions, '开始上传', self.start_upload)
        self.add_button(actions, '从断点续传', self.resume)
        self.add_button(actions, '查询已有任务', self.query_task)
        self.add_button(actions, '导出 JSON', lambda: self.export('json'))
        self.add_button(actions, '导出 CSV', lambda: self.export('csv'))
        ttk.Label(frame, textvariable=self.status).grid(row=8, column=0, sticky='w')
        self.bar = ttk.Progressbar(frame, mode='indeterminate')
        self.bar.grid(row=8, column=1, columnspan=2, sticky='ew', padx=(12, 0))
        self.output = tk.Text(frame, height=13, wrap='word', font=('Microsoft YaHei UI', 10), state='disabled')
        self.output.grid(row=9, column=0, columnspan=3, sticky='nsew', pady=(12, 0))
        ttk.Entry(frame, textvariable=self.identifier, state='readonly').grid(row=10, column=0, columnspan=3, sticky='ew', pady=(8, 0))
        root.protocol('WM_DELETE_WINDOW', self.close)
        root.after(100, self.drain_events)

    def add_button(self, parent, label, command):
        button = ttk.Button(parent, text=label, command=command)
        button.pack(side='left', padx=(0, 8))
        self.controls.append(button)

    def reset_selection(self):
        self.paths, self.folder = [], None
        self.selection.set('请选择文件')

    def choose_files(self):
        if self.mode.get() == 'single':
            value = filedialog.askopenfilename(title='选择样本')
            paths = [value] if value else []
        else:
            paths = list(filedialog.askopenfilenames(title='选择最多100个样本'))
        if paths:
            self.paths, self.folder = paths, None
            self.selection.set(f'已选择 {len(paths)} 个文件，首个为 {paths[0]}')

    def choose_folder(self):
        if self.mode.get() != 'batch':
            messagebox.showinfo('选择上传方式', '请先选择批量上传。')
            return
        folder = filedialog.askdirectory(title='选择样本文件夹')
        if folder:
            self.folder, self.paths = folder, []
            self.selection.set(folder)

    def run(self, action):
        if self.busy:
            return
        try:
            client = AIDefenderClient(self.base.get().strip(), self.key.get().strip(),
                                     progress=lambda message: self.events.put(('log', message)))
        except ValueError as error:
            messagebox.showerror('连接配置', str(error))
            return
        self.busy = True
        self.bar.start()
        for control in self.controls:
            control.configure(state='disabled')
        self.status.set('正在处理')
        self.worker = threading.Thread(target=self.execute, args=(action, client), daemon=True)
        self.worker.start()

    def execute(self, action, client):
        try:
            action(client)
        except ApiError as error:
            self.events.put(('error', f'HTTP {error.status}，{error}。已有断点可用于重试。'))
        except Exception as error:
            # Exception messages from network libraries can contain URLs or headers.
            self.events.put(('error', str(error) if isinstance(error, ValueError) else
                             '操作未完成，请检查网络、文件和服务状态，使用原断点重试。'))
        finally:
            client.session.close()
            self.events.put(('done', None))

    def start_upload(self):
        if not self.paths and not self.folder:
            messagebox.showinfo('选择样本', '请先选择文件或文件夹。')
            return
        batch = self.mode.get() == 'batch'
        paths, folder = list(self.paths), self.folder
        state = filedialog.asksaveasfilename(title='保存上传断点（续传时使用此文件）',
            defaultextension='.json', initialfile='aidefender-upload-' + uuid.uuid4().hex[:8] + '.json',
            filetypes=[('JSON', '*.json')])
        if not state:
            return
        if Path(state).exists():
            messagebox.showinfo('断点文件', '请为新任务选择新文件。已有任务使用“从断点续传”。')
            return
        def upload(client):
            if batch:
                result = client.submit_folder(folder, state) if folder else client.submit_files(paths, state)
            else:
                content = client._file_content(paths[0])
                record = {'kind': 'single', 'base_url': client.base_url, 'file': str(Path(paths[0]).resolve()),
                          'sha256': hashlib.sha256(content).hexdigest(), 'request_id': uuid.uuid4().hex}
                with Path(state).open('x', encoding='utf-8') as output:
                    json.dump(record, output, ensure_ascii=False, indent=2)
                result = client.submit(paths[0], record['request_id'])
            self.events.put(('log', f'断点文件 {state}'))
            self.follow(client, result, batch)
        self.run(upload)

    def resume(self):
        path = filedialog.askopenfilename(title='选择原上传断点', filetypes=[('JSON', '*.json')])
        if not path:
            return
        def upload(client):
            state = json.loads(Path(path).read_text(encoding='utf-8'))
            if state.get('base_url') != client.base_url:
                raise ValueError('服务地址与断点记录不一致。')
            if state.get('kind') == 'single':
                content = client._file_content(state['file'])
                if hashlib.sha256(content).hexdigest() != state['sha256']:
                    raise ValueError('文件内容与断点记录不一致。')
                self.follow(client, client.submit(state['file'], state['request_id']), False)
            else:
                files = [Path(state['folder']) / item['relative_path'] for item in state['manifest']['items']]
                # Reuse the original root so nested and selected-file manifests retain their identity.
                result = client._submit_files(files, Path(state['folder']), Path(path))
                self.follow(client, result, True)
        self.run(upload)

    def query_task(self):
        from tkinter.simpledialog import askstring
        identifier = askstring('读取任务', '输入任务编号或批次编号，批量任务需先选择批量上传模式。')
        if identifier:
            batch = self.mode.get() == 'batch'
            self.run(lambda client: self.follow(client, client.batch_result(identifier.strip()) if batch
                                               else client.result(identifier.strip()), batch))

    def follow(self, client, result, batch):
        identifier = result['batch_id'] if batch else result['task_id']
        deadline = time.monotonic() + 600
        while True:
            self.events.put(('result', (result, identifier if batch else None)))
            if result.get('status') not in ACTIVE or time.monotonic() >= deadline:
                return
            time.sleep(3)
            result = client.batch_result(identifier) if batch else client.result(identifier)

    def export(self, kind):
        if not self.result:
            messagebox.showinfo('导出结果', '请先上传或查询任务。')
            return
        if kind == 'csv' and not self.batch_id:
            messagebox.showinfo('导出 CSV', 'CSV适用于批量任务，单文件可导出JSON。')
            return
        target = filedialog.asksaveasfilename(defaultextension='.' + kind,
            initialfile='aidefender-result.' + kind, filetypes=[(kind.upper(), '*.' + kind)])
        if not target:
            return
        if kind == 'json':
            try:
                Path(target).write_text(json.dumps(self.result, ensure_ascii=False, indent=2), encoding='utf-8')
                self.log('JSON已保存。')
            except OSError:
                messagebox.showerror('保存失败', '请检查目标路径和写入权限。')
        else:
            batch_id = self.batch_id
            def save(client):
                exported = client._batch_request(batch_id + '/csv')
                Path(target).write_text(exported['content'], encoding='utf-8')
                self.events.put(('log', 'CSV已保存。'))
            self.run(save)

    def log(self, text):
        self.output.configure(state='normal')
        self.output.insert('end', text + '\n')
        self.output.see('end')
        self.output.configure(state='disabled')

    def drain_events(self):
        try:
            while True:
                kind, value = self.events.get_nowait()
                if kind == 'log':
                    self.log(value)
                elif kind == 'error':
                    self.status.set('操作未完成')
                    self.log(value)
                elif kind == 'result':
                    self.result, self.batch_id = value
                    self.identifier.set(self.result.get('batch_id') or self.result.get('task_id', ''))
                    self.status.set(STATUS.get(self.result.get('status'), str(self.result.get('result', '已返回结果'))))
                    counts = self.result.get('counts')
                    if counts:
                        self.log(' · '.join(f'{STATUS.get(key, key)} {count}' for key, count in counts.items()))
                    if self.result.get('status') not in ACTIVE:
                        self.log(json.dumps(self.result, ensure_ascii=False, indent=2))
                elif kind == 'done':
                    self.busy = False
                    self.bar.stop()
                    for control in self.controls:
                        control.configure(state='normal')
        except queue.Empty:
            pass
        self.root.after(100, self.drain_events)

    def close(self):
        if self.busy and not messagebox.askyesno('退出客户端', '正在上传或查询。退出后可通过断点恢复，已提交任务会继续执行。确定退出？'):
            return
        self.key.set('')
        self.root.destroy()


def main():
    root = tk.Tk()
    UploadWindow(root)
    if '--smoke-test' in sys.argv:
        root.after(1200, root.destroy)
    root.mainloop()


if __name__ == '__main__':
    main()
