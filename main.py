from __future__ import annotations

import argparse
import concurrent.futures as futures
import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import queue
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WIN = os.name == 'nt'
MIB = 1024**2
STATE = Path(os.environ.get('LOCALAPPDATA', str(Path.home()))) / 'GameShiftGlass'
DEFAULTS = {'ssd': r'C:\Games', 'hdd': r'D:\Games', 'extra': [r'D:\NY_games'],
            'threads': 2, 'full': True, 'wall': True, 'shade': 42, 'bend': 100, 'depth': 100, 'glint': 100, 'angle': 48}
JUNCTION = 0xA0000003
SYMLINK = 0xA000000C
PREFIX = '.gameshift-'
LOCK = threading.RLock()


class Problem(Exception):
    pass


class Cancelled(Problem):
    pass


def require(ok, message):
    if not ok:
        raise Problem(message)


def describe(exc):
    return str(exc) or type(exc).__name__


def norm(p):
    return os.path.normcase(os.path.abspath(p))


def exists(p):
    try:
        os.lstat(p)
        return True
    except FileNotFoundError:
        return False


def related(a, b):
    try:
        return os.path.commonpath([norm(a), norm(b)]) in (norm(a), norm(b))
    except ValueError:
        return False


def key(st):
    return st.st_dev, st.st_ino


def stamp(st):
    return st.st_size, st.st_mtime_ns, *key(st)


def reparse(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, 'st_file_attributes', 0) & 0x400)


def atomic_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.' + secrets.token_hex(6))
    with tmp.open('x', encoding='utf-8') as out:
        json.dump(obj, out, ensure_ascii=False, indent=2)
        out.flush()
        os.fsync(out.fileno())
    os.replace(tmp, path)


def load_json(p, default):
    try:
        return json.loads(p.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return default


def local_ntfs(p):
    require(p.is_absolute() and '..' not in p.parts, 'Нужен абсолютный локальный путь.')
    if not WIN:
        return
    require(len(p.drive) == 2 and p.drive[0].isalpha() and p.drive[1] == ':',
            'Подходят только локальные диски с буквой.')
    k = ctypes.windll.kernel32
    require(k.GetDriveTypeW(p.anchor) == 3, 'Нужен доступный локальный диск: ' + p.anchor)
    fs = ctypes.create_unicode_buffer(64)
    require(k.GetVolumeInformationW(p.anchor, None, 0, None, None, None, fs, len(fs))
            and fs.value.upper() == 'NTFS', 'Не удалось подтвердить NTFS: ' + p.anchor)
    require(all(x == x.rstrip(' .') and ':' not in x for x in p.parts[1:]),
            'Неоднозначное имя Windows: ' + str(p))


def plain(p):
    """Проверяем каждый компонент до обращения к дочерним путям."""
    local_ntfs(p)
    for folder in [*reversed(p.parents), p]:
        st = os.lstat(folder)
        require(not reparse(st) and stat.S_ISDIR(st.st_mode),
                'Путь проходит через ссылку или не является папкой: ' + str(folder))
    return st


def safe_root(p, missing=False):
    local_ntfs(p)
    require(p.parent != p, 'Укажи папку с играми, а не корень диска.')
    if WIN:
        special = [Path(os.environ[k]) for k in ('SystemRoot','ProgramData') if os.environ.get(k)]
        special += [Path(os.environ[k]) for k in ('LOCALAPPDATA','APPDATA')
                   if os.environ.get(k)]
        require(not any(related(p, x) for x in special) and norm(p) != norm(Path.home()),
                'Выбери отдельную папку с играми вне системных каталогов.')
        require(p.parts[1].casefold() not in ('$recycle.bin','system volume information','recovery')
                and not (len(p.parts)==2 and p.name.casefold() in ('users','program files','program files (x86)')),
                'Укажи конкретную библиотеку игр.')
    plain(p.parent)
    if not missing or exists(p):
        plain(p)


def link_target(p):
    st = os.lstat(p)
    require(reparse(st) and (not WIN or getattr(st,'st_reparse_tag',0) in (JUNCTION, SYMLINK)),
            'Неизвестный тип ссылки: ' + str(p))
    raw = os.readlink(p)
    if WIN and raw.startswith('\\\\?\\'):
        raw = raw[4:]
        require(len(raw)>2 and raw[1:3]==':\\', 'Сетевые ссылки и точки подключения томов пропущены.')
    target = Path(os.path.normpath(p.parent / raw))
    local_ntfs(target)
    return target


def check_link(p, target):
    require(norm(link_target(p)) == norm(target) and os.path.samefile(p, target),
            'Цель ссылки изменилась: ' + str(p))


def make_link(p, target):
    """Создание NTFS Junction без cmd.exe и разбора командной строки."""
    require(not exists(p), 'Место для ссылки занято.')
    plain(target)
    if not WIN:  # Применяется только для тестов во временных каталогах.
        p.symlink_to(target, target_is_directory=True)
        return
    from ctypes import wintypes as w
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    create = k.CreateFileW
    create.argtypes = [w.LPCWSTR,w.DWORD,w.DWORD,w.LPVOID,w.DWORD,w.DWORD,w.HANDLE]
    create.restype = w.HANDLE
    control = k.DeviceIoControl
    control.argtypes = [w.HANDLE,w.DWORD,w.LPVOID,w.DWORD,w.LPVOID,w.DWORD,
                        ctypes.POINTER(w.DWORD),w.LPVOID]
    control.restype = w.BOOL
    k.CloseHandle.argtypes = [w.HANDLE]
    sub = ('\\??\\' + str(target)).encode('utf-16le')
    display = str(target).encode('utf-16le')
    body = struct.pack('<HHHH',0,len(sub),len(sub)+2,len(display)) + sub + bytes(2) + display + bytes(2)
    require(len(body)+8<=16384, 'Слишком длинный путь для точки соединения.')
    data = struct.pack('<IHH', JUNCTION,len(body),0)+body
    buf = ctypes.create_string_buffer(data)
    p.mkdir()
    try:
        h = create(str(p),0x40000000,0,None,3,0x02200000,None)
        if h == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            done = w.DWORD()
            if not control(h,0x900A4,buf,len(data),None,0,ctypes.byref(done),None):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            k.CloseHandle(h)
        check_link(p, target)
    except Exception:
        with contextlib.suppress(OSError):
            p.rmdir()
        raise


def remove_link(p, target):
    check_link(p, target)
    if WIN:
        os.rmdir(p)
    else:
        p.unlink()


def move_name(src, dst):
    require(not exists(dst), 'Путь уже занят: ' + str(dst))
    os.rename(src, dst)  # На Windows не затирает существующее назначение.


def quick_size(path, paused):
    """Фоновая оценка для списка. Перед переносом создаётся строгий снимок заново."""
    plain(path)
    folders=[path]
    amount=count=dirs=0
    while folders:
        here=folders.pop();dirs+=1
        require(not paused(), 'Подсчёт приостановлен.')
        require(not reparse(os.lstat(here)), 'Обнаружена вложенная ссылка.')
        with os.scandir(here) as entries:
            for e in entries:
                st=e.stat(follow_symlinks=False)
                require(not reparse(st), 'Вложенная ссылка: '+e.path)
                if stat.S_ISDIR(st.st_mode):
                    folders.append(e.path)
                elif stat.S_ISREG(st.st_mode):
                    count+=1
                    amount+=st.st_size
    return dict(size=amount,count=count,reserve=max(256*MIB,4096*(count+dirs)))


def inventory(path, stop=lambda: None, allow_empty=False):
    """Точное дерево, включая пустые каталоги. Не следуем за вложенными ссылками."""
    root_id = key(plain(path))
    folders, files, todo = {}, {}, [path]
    while todo:
        stop()
        here = todo.pop()
        sd = os.lstat(here)
        require(not reparse(sd) and stat.S_ISDIR(sd.st_mode), 'Подмена папки: '+str(here))
        folders[str(here.relative_to(path))] = key(sd)
        with os.scandir(here) as entries:
            for e in entries:
                stop()
                st = os.lstat(e.path)
                require(not reparse(st), 'Вложенная ссылка или облачный файл: '+e.path)
                require(not getattr(st,'st_file_attributes',0) & (0x4000 | 0x1000),
                        'Зашифрованный или автономный файл: '+e.path)
                if WIN:
                    require(e.name.rstrip(' .')==e.name, 'Имя с точкой или пробелом на конце: '+e.path)
                if stat.S_ISDIR(st.st_mode):
                    todo.append(Path(e.path))
                else:
                    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1,
                            'Специальный файл или жёсткая ссылка: '+e.path)
                    files[str(Path(e.path).relative_to(path))] = stamp(st)
    require(root_id==folders['.'], 'Исходная папка была заменена.')
    require(allow_empty or files, 'Папка не содержит файлов.')
    return folders, files


def total(tree):
    return sum(v[0] for v in tree[1].values())


def compare_tree(src, copy):
    require(src[0].keys()==copy[0].keys() and src[1].keys()==copy[1].keys(),
            'В копии отличается состав файлов или папок.')
    for f, rec in src[1].items():
        require(rec[:2] == copy[1][f][:2], 'Размер или время изменения не совпали: '+f)


def guarded_cleanup(folder, expected):
    """Удалять только элементы подтверждённого снимка. Не использовать rmtree по ссылке."""
    require(inventory(folder, allow_empty=True)==expected, 'Папка изменилась. Автоочистка остановлена.')
    dirs, files = expected
    for name in sorted(dirs, key=lambda x:len(Path(x).parts)):
        st=os.lstat(folder/name)
        require(not reparse(st) and key(st)==dirs[name], 'Подмена каталога.')
    for name, old in files.items():
        p=folder/name
        st=os.lstat(p)
        require(not reparse(st) and stamp(st)==old and st.st_nlink==1, 'Файл изменился: '+name)
        if WIN and getattr(st, 'st_file_attributes',0)&1:
            os.chmod(p, stat.S_IWRITE)
        p.unlink()
    for name in sorted(dirs, key=lambda x:len(Path(x).parts), reverse=True):
        p=folder/name
        st=os.lstat(p)
        require(not reparse(st) and key(st)==dirs[name], 'Каталог изменился.')
        if WIN and getattr(st, 'st_file_attributes',0)&1:
            os.chmod(p,stat.S_IWRITE)
        p.rmdir()


def sha_pass(path, tree, stop, update):
    result = {}
    read = 0
    last = 0
    for name, sig in sorted(tree[1].items()):
        p = path / name
        stop()
        st = os.lstat(p)
        require(not reparse(st) and stamp(st)==sig, 'Файл изменён: '+name)
        h = hashlib.sha256()
        with p.open('rb', buffering=0) as f:
            while data := f.read(2*MIB):
                stop()
                h.update(data)
                read += len(data)
                if time.monotonic()-last > .2:
                    update(read)
                    last = time.monotonic()
        result[name] = h.digest()
    update(read)
    return result


def io_write_bytes(proc):
    class Counters(ctypes.Structure):
        _fields_ = [(name,ctypes.c_ulonglong) for name in ('rc','wc','oc','rb','wb','ob')]
    k=ctypes.windll.kernel32
    c=Counters()
    if k.GetProcessIoCounters(ctypes.c_void_p(int(proc._handle)),ctypes.byref(c)):
        return c.wb
    return 0


def robocopy(src, stage, threads, unbuffered, stop, progress):
    require(WIN, 'Для переноса требуется Windows.')
    folder = ctypes.create_unicode_buffer(2048)
    require(0 < ctypes.windll.kernel32.GetSystemDirectoryW(folder,len(folder)) < len(folder),
            'Не найден системный каталог Windows.')
    exe = Path(folder.value) / 'robocopy.exe'
    require(exe.is_file(), 'Не найден Robocopy в System32.')
    args=[str(exe),str(src),str(stage),'/E','/COPY:DAT','/DCOPY:DAT','/XJ','/SL',
          '/MT:'+str(threads),'/R:1','/W:1','/NFL','/NDL','/NP','/NJH','/NJS','/UNICODE']
    if unbuffered:
        args.append('/J')
    with tempfile.TemporaryFile() as log:
        proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,
                              shell=False,creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            while proc.poll() is None:
                stop()
                with contextlib.suppress(AttributeError, OSError):
                    progress(io_write_bytes(proc))
                time.sleep(.25)
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait()
        if proc.returncode not in (0,1):
            log.seek(0)
            tail=log.read(8192).decode('utf-16-le','replace').strip()[-700:]
            raise Problem('Robocopy: код '+str(proc.returncode)+'. '+tail)


def in_roots(p,roots):
    return any(norm(p.parent)==norm(x) for x in roots)


def list_games(roots):
    found, warnings = {}, []
    allowed = {norm(x) for x in roots}
    for r in roots:
        try:
            safe_root(r, missing=True)
            if not exists(r):
                continue
            with os.scandir(r) as entries:
                for e in entries:
                    if e.name.lower().startswith(PREFIX):
                        continue
                    p=Path(e.path)
                    try:
                        st=os.lstat(p)
                        link=reparse(st)
                        if not link and not stat.S_ISDIR(st.st_mode):
                            continue
                        if WIN and link and not getattr(st,'st_file_attributes',0)&16:
                            continue
                        row=dict(name=p.name,home=str(p),path=str(p),link=link,
                                 kind=('Junction' if getattr(st,'st_reparse_tag',0)==JUNCTION
                                       else 'Символическая ссылка' if link else 'Папка'),
                                 aliases=[],error='',ident=key(st))
                        dest=p
                        if link:
                            dest=link_target(p)
                            row['path']=str(dest)
                            require(norm(dest.parent) in allowed,
                                    'Добавь в библиотеки родительскую папку цели: '+str(dest.parent))
                            require(dest.name.casefold()==p.name.casefold(),
                                    'У ссылки и цели разные имена. Перенос отключён.')
                            plain(dest)
                            check_link(p,dest)
                        row['realID']=key(os.lstat(dest))
                        ident=norm(dest)
                    except (OSError,Problem) as ex:
                        row=dict(name=p.name,home=str(p),path=str(p),link=True,
                                 kind='Недоступно',aliases=[],error=describe(ex))
                        ident=norm(p)
                    prev=found.get(ident)
                    if prev and prev['link'] and row['link']:
                        if norm(prev['home']) != norm(p):
                            prev['aliases'].append(str(p))
                            prev['error']='К одной игре ведут несколько ссылок. Сначала проверь их вручную.'
                    elif not prev or link:
                        found[ident]=row
        except (Problem,OSError) as exc:
            warnings.append(str(r)+' · '+describe(exc))
    return sorted(found.values(),key=lambda g:(not g['link'],g['name'].casefold())), warnings


def plans_for(cfg):
    roots = [Path(p) for p in (cfg['ssd'],cfg['hdd'],*cfg['extra'])]
    return list(dict.fromkeys(roots))


def plan(row, cfg, roots, testing=False):
    require(not row['error'], row['error'])
    src, home = Path(row['path']), Path(row['home'])
    linked=row['link']
    returning=linked
    require(in_roots(src,roots) and in_roots(home,roots), 'Папка вне библиотек.')
    require(not src.name.lower().startswith(PREFIX), 'Служебное имя.')
    if 'targetRoot' in row:
        root=Path(row['targetRoot'])
        require(root in roots,'Целевая папка вне библиотек.')
        if linked and norm(root)==norm(home.parent):
            dest=home
        else:
            dest=root/src.name
            returning=False
    elif returning:
        dest=home
    else:
        dest=Path(cfg['hdd'] if norm(src.parent)==norm(cfg['ssd']) or
                  (not testing and src.drive.casefold()==Path(cfg['ssd']).drive.casefold())
                  else cfg['ssd']) / src.name
    require(not related(src,dest), 'Пути совпадают или вложены.')
    for x in (dest,src,home):
        require(not any(related(x,r) and norm(x.parent)!=norm(r) for r in roots),
                'Папки библиотек пересекаются.')
        require(not any(part.lower().startswith(PREFIX) for part in x.parts),'Служебное имя.')
        require(not related(x,STATE) and not related(x,Path(__file__).absolute()), 'Папка содержит GameShift.')
    if not testing:
        require(WIN and src.drive.casefold()!=dest.drive.casefold(),
                'Укажи библиотеки на двух разных дисках в настройках.')
    safe_root(src.parent)
    safe_root(dest.parent, missing=True)
    require(key(plain(src))==row['realID'] and key(os.lstat(home))==row['ident'],
            'Папка изменилась. Обнови список.')
    if linked:
        safe_root(home.parent)
        check_link(home,src)
    if not returning:
        require(not exists(dest), 'Папка назначения уже существует. Объединение отключено: '+str(dest))
    return src,home,dest,returning


class Transfer:
    """Все переименования выполняются в пределах своего тома, без замены чужих папок."""
    def __init__(self,row,cfg,state=STATE,copy=robocopy,testing=False):
        self.row,self.cfg,self.state,self.copy,self.testing=row,dict(cfg),state,copy,testing
        self.roots=plans_for(cfg)
        self.ticket=secrets.token_hex(10)
        self.journal=state/'pending.json'
        self.cancelled=threading.Event()
        self.status=dict(id=self.ticket,name=title_for(row['name']),phase='Подготовка',percent=0,done=False,
                         source=Path(row['path']).drive.upper(),target=Path(row.get('targetRoot','')).drive.upper(),cancel=True,detail='',rate=0,seconds=None,ok=False,bytes=0)
        self.lock=threading.RLock()
        self.started=time.monotonic()
        self.info={}

    def report(self,**changes):
        with self.lock:
            self.status.update(changes)

    def snapshot(self):
        with self.lock:
            return dict(self.status,elapsed=round(time.monotonic()-self.started,1))

    def stop(self):
        if self.cancelled.is_set():
            raise Cancelled('Операция отменена. Исходная папка осталась на месте.')

    def cancel(self):
        with self.lock:
            require(self.status['cancel'] and not self.status['done'],'Переключение уже началось.')
            self.cancelled.set()
            self.report(phase='Отмена',cancel=False)

    def save(self,step):
        self.info.update(step=step)
        atomic_json(self.journal,self.info)

    def run(self):
        try:
            self.transfer()
            self.report(totalSecs=round(time.monotonic()-self.started,1),ok=True,phase='Игра возвращена' if self.info['back'] else 'Игра перенесена',
                        detail=self.info['dest'],percent=100)
        except Exception as exc:
            self.report(phase='Отменено' if isinstance(exc,Cancelled) else 'Требуется проверка',
                        detail=describe(exc),ok=False)
        finally:
            self.report(done=True,cancel=False,rate=0,seconds=None)

    def transfer(self):
        require(not self.journal.exists(),'Есть незавершённый перенос. Проверь журнал.')
        self.report(phase='Проверка папок',percent=1)
        src,home,dest,back=plan(self.row,self.cfg,self.roots,self.testing)
        if not exists(dest.parent):
            dest.parent.mkdir()
        safe_root(dest.parent)
        tree=inventory(src,self.stop)
        if hasattr(self, 'expected'):
            require(self.expected==tree,'Игра изменилась после подтверждения. Обнови список.')
            del self.expected
        need=total(tree)
        require(need>0, 'Нет данных для переноса.')
        free=shutil.disk_usage(dest.parent).free
        reserve=max(256*MIB,4096*(len(tree[0])+len(tree[1])))
        require(free>=need+reserve,'Недостаточно места: нужно %.2f ГБ с запасом.'%((need+reserve)/1024**3))
        token=PREFIX+self.ticket
        stage=dest.parent/(token+'.part')
        old=src.parent/(token+'.old')
        oldlink=home.parent/(token+'.link')
        redirect=self.row['link'] and not back
        newlink=home.parent/(token+'.new')
        for p in (stage,old,oldlink,newlink):
            require(not exists(p), 'Временное имя занято.')
        self.info=dict(id=self.ticket,name=self.row['name'],src=str(src),home=str(home),
                       dest=str(dest),stage=str(stage),old=str(old),link=str(oldlink),
                       back=back,redirect=redirect,newlink=str(newlink),original=list(self.row['ident']),date=time.strftime('%Y-%m-%d %H:%M'))
        self.save('Копирование')
        created=None
        committed=False
        public=False
        moved_home=False
        made_link=False
        stage_tree=None
        try:
            stage.mkdir()
            created=key(plain(stage))
            n=self.cfg['threads']
            use_j=need/max(1,len(tree[1])) >= 16*MIB
            self.report(phase='Копирование',detail='Robocopy · /MT:'+str(n)+(' · /J' if use_j else ''),
                        percent=3,bytes=need,count=len(tree[1]))
            started=time.monotonic()
            def progress(amount):
                self.stop()
                current=min(amount,need)
                speed=current/max(.2,time.monotonic()-started)
                self.report(percent=round(3+min(.995,current/need)*72,1),rate=round(speed/MIB,1),
                            seconds=int((need-current)/speed) if speed>0 and current<need else None)
            self.copy(src,stage,n,use_j,self.stop,progress)
            copied=time.monotonic()
            self.report(copySecs=round(copied-started,2),avg=round(need/MIB/max(.01,copied-started),1))
            self.stop()
            self.report(phase='Сверка файлов',percent=76,detail='Имена, размеры, время изменения',rate=0,seconds=None)
            require(key(plain(stage))==created,'Временная папка изменилась.')
            stage_tree=inventory(stage,self.stop)
            compare_tree(tree,stage_tree)
            if self.cfg['full']:
                self.report(phase='Проверка SHA-256',percent=77,detail='Одновременное чтение двух дисков')
                amounts=[0,0]
                def tick(i,value):
                    with self.lock:
                        amounts[i]=value
                        self.report(percent=round(77+17*sum(amounts)/(2*need),1))
                with futures.ThreadPoolExecutor(2) as pool:
                    a=pool.submit(sha_pass,src,tree,self.stop,lambda b:tick(0,b))
                    b=pool.submit(sha_pass,stage,stage_tree,self.stop,lambda b:tick(1,b))
                    require(a.result()==b.result(),'SHA-256 не совпадает. Перенос остановлен.')
            self.report(phase='Повторная проверка',percent=95,detail='Проверяем, что игра не изменилась')
            require(tree==inventory(src,self.stop),'Исходная игра изменилась во время копирования.')
            require(stage_tree==inventory(stage,self.stop),'Копия изменилась во время проверки.')
            plan(self.row,self.cfg,self.roots,self.testing)
            rows,_=list_games(self.roots)
            same=next((x for x in rows if norm(x['home'])==norm(home)),None)
            require(same and not same['error'] and norm(same['path'])==norm(src),
                    'Появилась другая ссылка или изменился путь.')
            with self.lock:
                self.stop()
                self.report(phase='Переключение пути',detail='Не закрывай программу',cancel=False,percent=96,
                            verifySecs=round(time.monotonic()-copied,2))
            self.save('Переключение пути')
            if redirect:
                move_name(stage,dest)
                public=True
                make_link(newlink,dest)
                made_link=True
                check_link(newlink,dest)
                check_link(home,src)
                move_name(home,oldlink)
                moved_home=True
                move_name(newlink,home)
                check_link(home,dest)
            elif back:
                check_link(home,src)
                move_name(home,oldlink)
                moved_home=True
                move_name(stage,home)
                public=True
                require(key(plain(home))==created,'Проверка новой папки не пройдена.')
            else:
                move_name(stage,dest)
                public=True
                make_link(oldlink,dest)
                made_link=True
                check_link(oldlink,dest)
                move_name(home,old)
                moved_home=True
                move_name(oldlink,home)
                check_link(home,dest)
            committed=True
            self.save('Путь переключён. Проверка перед очисткой')
            require(inventory(dest)==stage_tree, 'Новая папка изменилась. Старая копия сохранена.')
            if back or redirect:
                if redirect:
                    check_link(home,dest)
                remove_link(oldlink,src)
                require(key(plain(src))==tree[0]['.'],'Исходный каталог изменился.')
                move_name(src,old)
            else:
                check_link(home,dest)
            self.report(phase='Освобождение места',percent=98,detail='Удаление проверенного оригинала')
            self.save('Очистка старой копии')
            require(key(plain(dest))==created,'Целевая папка изменилась. Старая копия сохранена.')
            if not back:
                check_link(home,dest)
            guarded_cleanup(old,tree)
            self.journal.unlink()
        except BaseException as exc:
            if committed:
                raise Problem('Новый путь уже подключён. Проверь остатки старой копии в журнале. '+describe(exc)) from exc
            try:
                if moved_home:
                    if redirect:
                        if exists(home):
                            check_link(home,dest)
                            move_name(home,newlink)
                        check_link(oldlink,src)
                        move_name(oldlink,home)
                        check_link(home,src)
                    elif back:
                        if public:
                            require(key(plain(home))==created, 'Нельзя безопасно вернуть папку.')
                            move_name(home,stage)
                            public=False
                        check_link(oldlink,src)
                        move_name(oldlink,home)
                    else:
                        if exists(home):
                            check_link(home,dest)
                            move_name(home,oldlink)
                        require(key(plain(old))==tree[0]['.'],'Изменилась резервная папка.')
                        move_name(old,home)
                if made_link and exists(newlink if redirect else oldlink):
                    remove_link(newlink if redirect else oldlink,dest)
                if public:
                    require(key(plain(dest))==created,'Путь копии изменён.')
                    move_name(dest,stage)
                if created is not None and exists(stage):
                    require(key(plain(src))==tree[0]['.'],'Исходный каталог недоступен. Копия сохранена.')
                    if back or redirect:
                        check_link(home,src)
                    require(key(plain(stage))==created,'Неизвестный каталог.')
                    partial=inventory(stage,allow_empty=True)
                    require(partial[0].keys()<=tree[0].keys() and partial[1].keys()<=tree[1].keys(),
                            'В рабочей папке есть неизвестные файлы.')
                    if stage_tree is not None:
                        require(partial==stage_tree, 'Копия изменилась.')
                    guarded_cleanup(stage,partial)
                self.journal.unlink()
            except Exception as rollback:
                raise Problem(describe(exc)+' Откат не завершён: '+describe(rollback)) from exc
            raise


def reserve_for(tree):
    return max(256*MIB,4096*(len(tree[0])+len(tree[1])))


def pick_target(row,cfg,target=None):
    """Only configured roots are eligible. Preserve the original home on a return."""
    roots=plans_for(cfg)
    src,home=Path(row['path']),Path(row['home'])
    ssd=Path(cfg['ssd']).drive.upper()
    choices={}
    for root in roots:
        drive=root.drive.upper()
        if (drive==ssd)!=(src.drive.upper()==ssd):
            choices.setdefault(drive,root)
    if row['link'] and home.drive.upper() in choices:
        choices[home.drive.upper()]=home.parent
    if target is None:
        target=home.drive.upper() if row['link'] and home.drive.upper() in choices else (
            Path(cfg['hdd']).drive.upper() if src.drive.upper()==ssd else ssd)
    require(target in choices,'Выбери другую подключённую библиотеку.')
    return dict(row,targetRoot=str(choices[target]))


def check_capacity(moves,free):
    """Simulate operations in order. Don't spend the space of the incoming HDD game early."""
    balance=dict(free)
    for source,target,size,reserve in moves:
        require(size>0 and source!=target and target in balance and source in balance,'Проверь диски и размеры игр.')
        deficit=size+reserve-balance[target]
        require(deficit<=0, 'На '+target+' не хватает %.2f ГБ с запасом. Выбери другой диск или освободи место.'%(deficit/1024**3))
        balance[target]-=size
        balance[source]+=size
    return balance


def inspect_queue(tasks,cfg,testing=False,stop=lambda:None,verify=False):
    roots=plans_for(cfg)
    moves=[];free={};steps=[];occupied=set();identities=set()
    for row,tree in tasks:
        stop()
        src,home,dest,back=plan(row,cfg,roots,testing)
        paths={norm(src),norm(dest),norm(home)}
        require(not paths.intersection(occupied) and row['realID'] not in identities,
                'В плане повторяется игра или совпадают папки назначения. Измени выбор.')
        occupied.update(paths);identities.add(row['realID'])
        if verify:
            require(inventory(src,stop)==tree,'Изменились файлы «'+row['name']+'». Составь план заново.')
        drives=[]
        for p in (src,dest):
            drive=str(p.parent) if testing else p.drive.upper()
            drives.append(drive)
            if drive not in free:
                free[drive]=shutil.disk_usage(p.parent if testing else p.anchor).free
        size=total(tree)
        moves.append((*drives,size,reserve_for(tree)))
        steps.append(dict(name=row['name'],source=str(src),dest=str(dest),home=str(home),
                          size=size,drive=drives[0],target=drives[1],back=back))
    after=check_capacity(moves,free)
    return dict(steps=steps,after=after,free=free)


class MoveQueue:
    """One verified transfer per journal. Stop on the first failure, never undo completed games."""
    def __init__(self,tasks,cfg,state,copy=robocopy,testing=False):
        self.tasks=tasks
        self.cfg=dict(cfg)
        self.state=state
        self.copy=copy
        self.testing=testing
        self.ticket=secrets.token_hex(12)
        self.lock=threading.RLock()
        self.current=None
        self.finished=[]
        self.spaces={}
        self.stopped=False
        self.started=time.monotonic()
        self.result=None

    def snapshot(self):
        with self.lock:
            if self.result:
                return dict(self.result)
            n=len(self.tasks);i=len(self.finished)
            item=self.current.snapshot() if self.current else dict(phase='Перепроверка очереди',percent=0,detail='',cancel=True)
            pct=(i+item['percent']/100)*100/n
            return dict(item,id=self.ticket,name=title_for(self.tasks[min(i,n-1)][0]['name']),done=False,
                        index=min(i+1,n),length=n,percent=round(pct,1),completed=list(self.finished),spaces=dict(self.spaces),
                        cancel=not self.stopped and (item['cancel'] or i<n-1),ok=False)

    def cancel(self):
        with self.lock:
            require(not self.result and self.snapshot()['cancel'],'Завершается последняя операция.')
            self.stopped=True
            if self.current:
                with contextlib.suppress(Problem):
                    self.current.cancel()

    def stop(self):
        if self.stopped:
            raise Cancelled('Оставшиеся переносы отменены.')

    def run(self):
        ok=False;phase='Очередь остановлена';message=''
        try:
            inspect_queue(self.tasks,self.cfg,self.testing,self.stop,True)
            for row,tree in self.tasks:
                with self.lock:
                    self.stop()
                    job=Transfer(row,self.cfg,self.state,self.copy,self.testing)
                    job.expected=tree
                    self.current=job
                job.run()
                status=job.snapshot()
                if not status['ok']:
                    if status['phase']=='Отменено':
                        raise Cancelled(status['detail'])
                    raise Problem(row['name']+' · '+status['detail'])
                with self.lock:
                    self.finished.append(dict(name=title_for(row['name']),home=row['home'],dest=job.info['dest']))
                    for path in (Path(row['path']),Path(job.info['dest'])):
                        if not self.testing:
                            with contextlib.suppress(OSError):
                                self.spaces[path.drive.upper()]=shutil.disk_usage(path.anchor).free
                    self.current=None
            ok=True;phase='Все игры перенесены'
        except Exception as exc:
            if isinstance(exc,Cancelled):
                phase='Очередь отменена'
            message=describe(exc)
        finally:
            with self.lock:
                n=len(self.tasks);i=len(self.finished)
                detail=('Завершено %d из %d. '%(i,n))+message
                if i:
                    detail+='\n'+'\n'.join('✓ '+x['dest'] for x in self.finished)
                self.result=dict(id=self.ticket,name=title_for(self.tasks[-1][0]['name']),phase=phase,detail=detail,
                    percent=round(i*100/n,1),length=n,index=min(n,i+1),completed=list(self.finished),spaces=dict(self.spaces),
                    ok=ok,done=True,cancel=False,totalSecs=round(time.monotonic()-self.started,1))


def reserve_queue(app,body):
    request=body.get('moves')
    with LOCK:
        require(WIN and not app.closed and not active(app) and not read_pending(app.state),'Проверь текущую операцию.')
        require(isinstance(request,list) and 2<=len(request)<=len(app.rows),'Нужны игры с SSD и одна игра для установки.')
        cfg=app.cfg
        ssd=Path(cfg['ssd']).drive.upper()
        chosen=[];seen=set()
        for i,entry in enumerate(request):
            k=entry['key'];dest=entry['target']
            require(isinstance(dest,str) and k in app.rows and k not in seen,'Обнови список игр.')
            seen.add(k)
            row=app.rows[k]
            require((i==len(request)-1)==(dest==ssd),'Последняя игра должна переноситься на SSD.')
            chosen.append((k,row,pick_target(row,cfg,dest)))
    tasks=[]
    with app.busy:
        for _,_,row in chosen:
            src,_,_,_=plan(row,cfg,plans_for(cfg))
            tasks.append((row,inventory(src)))
        result=inspect_queue(tasks,cfg)
    with LOCK:
        require(not active(app) and not app.closed and cfg is app.cfg and
                all(app.rows.get(k) is old for k,old,_ in chosen),'Обнови список игр.')
        token=secrets.token_hex(16)
        app.plans.clear()
        app.plans[token]=(None,time.monotonic(),tasks)
        return dict(result,ticket=token)


def wallpaper():
    """Локальное изображение. Никаких снимков окон, внешних запросов и зависимостей."""
    if not WIN:
        return None
    import winreg
    base=Path(os.environ['APPDATA'])/'Microsoft'/'Windows'/'Themes'
    paths=[]
    buf=ctypes.create_unicode_buffer(32768)
    if ctypes.windll.user32.SystemParametersInfoW(0x73,len(buf),buf,0) and buf.value:
        paths.append(Path(buf.value))
    with contextlib.suppress(OSError):
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,r'Control Panel\Desktop') as reg:
            paths.append(Path(os.path.expandvars(winreg.QueryValueEx(reg,'WallPaper')[0])))
    paths.append(base/'TranscodedWallpaper')
    with contextlib.suppress(OSError):
        paths+=sorted((base/'CachedFiles').glob('CachedWallpaper*'),key=lambda x:x.stat().st_mtime,reverse=True)
    for p in dict.fromkeys(paths):
        try:
            if len(p.drive)!=2 or ctypes.windll.kernel32.GetDriveTypeW(p.anchor)!=3:
                continue
            if reparse(os.lstat(p)) or not p.is_file() or not (0 < p.stat().st_size <= 36*MIB):
                continue
            data=p.read_bytes()
            for sig,kind in ((b'\xff\xd8\xff','jpeg'),(b'\x89PNG\r\n\x1a\n','png'),(b'BM','bmp'),(b'RIFF','webp')):
                if data.startswith(sig) and (kind!='webp' or data[8:12]==b'WEBP'):
                    return 'image/'+kind,data
        except OSError:
            pass
    return None



# Covers are cached by stable shortcut path. No network traffic during scanning.
import base64
import re
import zlib
import functools

def title_for(name):
    value=re.sub(r'(?i)[ ._-]+(?:InsaneRamZes|RUNE|CODEX|FitGirl|DODI|GOG|repack|portable)(?:[ -].*)?$','',name)
    value=re.sub(r'(?i)[ ._-]+(?:build|v)\s*\d+(?:\.\d+)*$', '',value)
    return re.sub(r'[._]+',' ',value).strip() or name


def cover_key(row):
    return hashlib.sha256(norm(row['home']).encode('utf-8')).hexdigest()


def picture_type(raw):
    for sig,mime in [(b'\xff\xd8\xff','jpeg'),(b'\x89PNG\r\n\x1a\n','png'),(b'RIFF','webp')]:
        if raw.startswith(sig) and (mime!='webp' or raw[8:12]==b'WEBP'):
            return 'image/'+mime
    raise Problem('Неизвестный формат обложки.')


def cover_file(app,row):
    return app.state/'covers'/(cover_key(row)+'.img')


def put_cover(file,raw):
    require(0<len(raw)<=6*MIB,'Слишком большая обложка.')
    picture_type(raw)
    file.parent.mkdir(parents=True,exist_ok=True)
    tmp=file.with_suffix('.'+secrets.token_hex(10))
    try:
        tmp.write_bytes(raw)
        os.replace(tmp,file)
    finally:
        tmp.unlink(missing_ok=True)


@functools.lru_cache(maxsize=1)
def steam_index():
    index={}
    if not WIN:return index
    import winreg
    with contextlib.suppress(OSError):
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,r'Software\Valve\Steam') as reg:
            root=Path(winreg.QueryValueEx(reg,'SteamPath')[0])
        plain(root)
        libraries=[root]
        locations=root/'steamapps'/'libraryfolders.vdf'
        if locations.is_file():
            for match in re.findall(r'"path"\s*"([^"]+)"',locations.read_text(encoding='utf-8',errors='ignore')):
                p=Path(match.replace('\\\\','\\'))
                if len(p.drive)==2 and p not in libraries:libraries.append(p)
        cache=root/'appcache'/'librarycache'
        plain(cache)
        for lib in libraries:
            with contextlib.suppress(OSError,Problem):
                plain(lib/'steamapps')
                for file in (lib/'steamapps').glob('appmanifest_*.acf'):
                    with contextlib.suppress(OSError):
                        if reparse(file.lstat()) or file.stat().st_size>2*MIB:continue
                        values=dict(re.findall(r'"(appid|name|installdir)"\s*"([^"]+)"',file.read_text(encoding='utf-8',errors='ignore')))
                        number=values.get('appid','')
                        if not number.isdigit():continue
                        for field in ('installdir','name'):
                            if values.get(field):
                                index[title_for(values[field]).casefold()]=(cache,number)
    return index


def steam_cover(row):
    found=steam_index().get(title_for(row['name']).casefold())
    if not found:return
    cache,number=found
    choices=[]
    with contextlib.suppress(OSError,Problem):
        folder=cache/number
        plain(folder)
        choices.extend(folder/name for name in ('header.jpg','library_hero.jpg','library_600x900.jpg'))
        for path in folder.glob('*.jpg'):
            if not reparse(path.lstat()):
                choices.append(path)
    choices.extend(cache/(number+'_'+name+'.jpg') for name in ('header','library_hero','library_600x900'))
    for path in choices:
        with contextlib.suppress(OSError,Problem):
            if not reparse(path.lstat()) and path.is_file() and path.stat().st_size<=6*MIB:
                raw=path.read_bytes()
                if picture_type(raw):return raw


def exe_cover(folder):
    """Ask the Windows shell for the embedded large icon, without starting the game."""
    if not WIN:return
    plain(folder)
    paths=[]
    for base in [folder,folder/'bin',folder/'Binaries'/'Win64',folder/'bin'/'x64']:
        with contextlib.suppress(OSError,Problem):
            plain(base)
            for path in base.glob('*.exe'):
                st=path.lstat()
                if not reparse(st) and stat.S_ISREG(st.st_mode) and not re.search(
                    r'(?i)unins|uninst|setup|redist|crash|helper|updat|anti.?cheat',path.stem):
                    paths.append((st.st_size,path))
    if not paths:return
    import ctypes as c
    from ctypes import wintypes as w
    shell=c.WinDLL('shell32')
    user=c.WinDLL('user32')
    gfx=c.WinDLL('gdi32')
    ptr=c.c_void_p
    def fn(dll,name,ret,*args):
        f=getattr(dll,name);f.restype=ret;f.argtypes=list(args);return f
    icon=ptr()
    take=fn(shell,'ExtractIconExW',w.UINT,w.LPCWSTR,c.c_int,c.POINTER(ptr),ptr,w.UINT)
    if take(str(max(paths)[1]),0,c.byref(icon),None,1)!=1 or not icon.value:return
    dc=bmp=old=None
    try:
        dc=fn(gfx,'CreateCompatibleDC',ptr,ptr)(None)
        if not dc:return
        pixels=ptr()
        width,height=96,58
        header=struct.pack('<IiiHHIIiiII',40,width,-height,1,32,0,0,0,0,0,0)
        bmp=fn(gfx,'CreateDIBSection',ptr,ptr,ptr,w.UINT,c.POINTER(ptr),ptr,w.DWORD)(dc,header,0,c.byref(pixels),None,0)
        if not bmp or not pixels.value:return
        select=fn(gfx,'SelectObject',ptr,ptr,ptr)
        old=select(dc,bmp)
        c.memmove(pixels,bytes([67,43,29,255])*(width*height),width*height*4)
        if not fn(user,'DrawIconEx',w.BOOL,ptr,c.c_int,c.c_int,ptr,c.c_int,c.c_int,w.UINT,ptr,w.UINT)(dc,28,9,icon,40,40,0,None,3):return
        gfx.GdiFlush()
        raw=c.string_at(pixels,4*width*height)
        def chunk(tag,body):
            return struct.pack('>I',len(body))+tag+body+struct.pack('>I',zlib.crc32(tag+body))
        rgb=bytearray()
        for i in range(0,len(raw),4):
            if i%(4*width)==0:rgb.append(0)
            rgb.extend(raw[i:i+3][::-1])
        return (b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',width,height,8,2,0,0,0))
                +chunk(b'IDAT',zlib.compress(rgb))+chunk(b'IEND',b''))
    finally:
        if old:select(dc,old)
        if bmp:fn(gfx,'DeleteObject',w.BOOL,ptr)(bmp)
        if dc:fn(gfx,'DeleteDC',w.BOOL,ptr)(dc)
        fn(user,'DestroyIcon',w.BOOL,ptr)(icon)


def get_art(app,row):
    dest=cover_file(app,row)
    if dest.exists():
        raw=dest.read_bytes()
        return picture_type(raw),raw
    if row['error'] or active(app):return
    with app.busy:
        if active(app) or key(plain(Path(row['path'])))!=row['realID']:return
        raw=steam_cover(row) or exe_cover(Path(row['path']))
        if raw:
            if not dest.exists():put_cover(dest,raw)
            return picture_type(raw),raw


def online_art(name):
    import urllib.parse as parse
    import urllib.request as req
    token=os.environ.get('STEAMGRIDDB_API_KEY','').strip()
    require(token,'Задай STEAMGRIDDB_API_KEY в переменных среды Windows и перезапусти GameShift.')
    class NoRedirect(req.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):return None
    opener=req.build_opener(NoRedirect)
    def fetch(url,api=False):
        headers={'User-Agent':'GameShift/1.0'}
        if api:headers['Authorization']='Bearer '+token
        with opener.open(req.Request(url,headers=headers),timeout=7) as response:
            value=response.read(6*MIB+1)
            require(len(value)<=6*MIB,'Слишком большой ответ.')
            return json.loads(value)['data'] if api else value
    base='https://www.steamgriddb.com/api/v2/'
    hits=fetch(base+'search/autocomplete/'+parse.quote(name,safe=''),True)
    require(hits,'В SteamGridDB ничего не найдено.')
    game=hits[0]
    images=fetch(base+'grids/game/'+str(int(game['id']))+'?dimensions=460x215,920x430&types=static&nsfw=false&humor=false',True)
    for entry in images:
        url=entry.get('url','')
        u=parse.urlsplit(url)
        if u.scheme=='https' and u.netloc in ('cdn.steamgriddb.com','cdn2.steamgriddb.com') and not entry.get('nsfw'):
            return fetch(url),game['name']
    raise Problem('Горизонтальная обложка не найдена.')


def wall_mode():
    if not WIN:
        return 'fill'
    import winreg
    with contextlib.suppress(OSError):
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,r'Control Panel\Desktop') as reg:
            if str(winreg.QueryValueEx(reg,'TileWallpaper')[0])=='1':
                return 'tile'
            value=str(winreg.QueryValueEx(reg,'WallpaperStyle')[0])
            return {'0':'center','2':'stretch','6':'fit','10':'fill','22':'span'}.get(value,'fill')
    return 'fill'


def capture_handles(app):
    """Сохраняем HWND, чтобы при каждом кадре обращаться напрямую к Win32."""
    if not WIN or not app.ui:
        return
    try:
        form=app.ui.native
        handle=form.Handle.ToInt64()
        client=handle
        with contextlib.suppress(Exception):
            candidate=form.webview.Handle.ToInt64()
            if candidate:
                client=candidate
        if handle:
            first=app.handles[0]!=int(handle)
            app.handles=(int(handle),int(client))
            if first:
                # На Windows 11 просим DWM скруглить внешние углы окна без заголовка.
                with contextlib.suppress(AttributeError,OSError):
                    ctypes.windll.dwmapi.DwmSetWindowAttribute(
                        ctypes.c_void_p(handle),33,ctypes.byref(ctypes.c_int(2)),4)
    except Exception:
        pass  # Ранние версии pywebview не предоставляют window.native.


def monitor_layout(user):
    from ctypes import wintypes as wt
    rects=[]
    callback=ctypes.WINFUNCTYPE(wt.BOOL,wt.HANDLE,wt.HDC,ctypes.POINTER(wt.RECT),ctypes.c_ssize_t)
    @callback
    def add(_monitor,_dc,bounds,_data):
        r=bounds.contents
        if r.right>r.left and r.bottom>r.top:
            rects.append([r.left,r.top,r.right-r.left,r.bottom-r.top])
        return True
    user.EnumDisplayMonitors.argtypes=[wt.HDC,ctypes.c_void_p,callback,ctypes.c_ssize_t]
    user.EnumDisplayMonitors(None,None,add,0)
    if not rects:
        rects=[[0,0,user.GetSystemMetrics(0),user.GetSystemMetrics(1)]]
    color=user.GetSysColor(1)
    return dict(monitors=sorted(rects),mode=wall_mode(),
                color='#%02x%02x%02x'%(color&255,(color>>8)&255,(color>>16)&255))


def window_samples(app):
    """Единая система физических пикселей для мониторов и области WebView2."""
    if not WIN:
        return
    from ctypes import wintypes as wt
    user=ctypes.WinDLL('user32',use_last_error=True)
    user.GetClientRect.argtypes=[wt.HWND,ctypes.POINTER(wt.RECT)]
    user.ClientToScreen.argtypes=[wt.HWND,ctypes.POINTER(wt.POINT)]
    for name in ('IsWindow','IsZoomed','IsIconic'):
        getattr(user,name).argtypes=[wt.HWND]
    old=None
    with contextlib.suppress(AttributeError):
        aware=user.SetThreadDpiAwarenessContext
        aware.argtypes=[ctypes.c_void_p]
        aware.restype=ctypes.c_void_p
        old=aware(-4)  # PER_MONITOR_AWARE_V2 только в этом потоке
    try:
        prev=None
        last_move=last_send=next_layout=0.
        layout=None
        while app.ui and not app.closed:
            top,client=app.handles
            if not top or not user.IsWindow(top):
                capture_handles(app)
                top,client=app.handles
                if not top or not user.IsWindow(top):
                    yield None
                    time.sleep(.25 if not prev else .8)
                    continue
            if not user.IsWindow(client):
                client=top
            now=time.monotonic()
            if now>=next_layout:
                layout=monitor_layout(user)
                next_layout=now+3
            origin=wt.POINT(0,0)
            rc=wt.RECT()
            if (not user.IsIconic(top) and user.GetClientRect(client,ctypes.byref(rc))
                    and user.ClientToScreen(client,ctypes.byref(origin)) and rc.right>0 and rc.bottom>0):
                item=dict(x=origin.x,y=origin.y,w=rc.right,h=rc.bottom,
                          maximized=bool(user.IsZoomed(top)),**layout)
                if item!=prev:
                    last_move=last_send=now
                    prev=item
                    yield item
            if now-last_send>10:
                last_send=now
                yield None
            time.sleep(.012 if now-last_move<.25 else .035 if not user.IsIconic(top) else .25)
    finally:
        if old:
            aware(old)


def native_control(app, action):
    win=app.ui
    require(win is not None, 'Отдельное окно отсутствует.')
    if action=='minimize':
        win.minimize()
    elif action=='toggle':
        with app.frame_lock:
            zoomed=app.maximized
            if WIN and app.handles[0]:
                zoomed=bool(ctypes.windll.user32.IsZoomed(ctypes.c_void_p(app.handles[0])))
            if zoomed:
                win.restore()
            else:
                win.maximize()
            app.maximized=not zoomed
    else:
        raise Problem('Неизвестная команда окна.')
    return {'maximized':app.maximized}


def active(app):
    return app.job and not app.job.snapshot()['done']


def read_pending(state):
    pending=load_json(state/'pending.json',None)
    if pending:
        pending['present']=[f for f in ('src','dest','old','link','stage','home','newlink') if pending.get(f) and exists(pending[f])]
    return pending


class App:
    def __init__(self,state=STATE):
        self.state=state
        self.settings=state/'settings.json'
        self.cfg={**DEFAULTS,**load_json(self.settings,{})}
        require(type(self.cfg['threads']) is int and self.cfg['threads'] in (1,2,4,8,16)
                and isinstance(self.cfg['full'],bool), 'Проверь параметры в settings.json.')
        self.job=None
        self.rows={}
        self.plans={}
        self.choices={}
        self.ui=None
        self.handles=(0,0)
        self.frame_lock=threading.Lock()
        self.maximized=False
        self.picker=queue.Queue()
        self.closed=False
        self.busy=threading.Semaphore(2)

    def choose(self):
        if self.ui:
            import webview
            kind=webview.FileDialog.FOLDER if hasattr(webview,'FileDialog') else webview.FOLDER_DIALOG
            names=self.ui.create_file_dialog(kind,allow_multiple=False)
            return names[0] if names else None
        fut=futures.Future()
        self.picker.put(fut)
        return fut.result(timeout=240)

    def listing(self):
        cfg=self.cfg
        roots=plans_for(cfg)
        rows,messages=list_games(roots)
        self.rows={}
        self.plans={}
        drives={}
        for i,p in enumerate(roots):
            d=p.drive.upper()
            if d in drives:
                continue
            try:
                local_ntfs(p)
                space=shutil.disk_usage(p.anchor)
                role='SSD' if d==Path(cfg['ssd']).drive.upper() else 'HDD' if d==Path(cfg['hdd']).drive.upper() else 'Диск'
                drives[d]=dict(id=d,role=role,root=str(p),free=space.free,total=space.total)
            except (OSError,Problem) as ex:
                if i<2:
                    messages.append(describe(ex))
        public=[]
        for r in rows:
            token=secrets.token_hex(14)
            self.rows[token]=r
            g={k:v for k,v in r.items() if k not in ('realID','ident')}
            g['key']=token
            g['name']=title_for(r['name'])
            g['drive']=Path(r['path']).drive.upper()
            g['targets']=[]
            if not r['error']:
                ssd=Path(cfg['ssd']).drive.upper()
                reasons=[]
                for drive in drives:
                    if (drive==ssd)==(g['drive']==ssd):
                        continue
                    try:
                        option=pick_target(r,cfg,drive)
                        _,_,dest,back=plan(option,cfg,roots)
                        g['targets'].append(dict(id=drive,dest=str(dest),back=back))
                    except (OSError,Problem) as ex:
                        reasons.append(describe(ex))
                if g['targets']:
                    default=next((x for x in g['targets'] if x['back']),g['targets'][0])
                    g.update(target=default['id'],dest=default['dest'],back=default['back'])
                else:
                    g['blocked']=' · '.join(reasons) or 'Нет доступной целевой библиотеки.'
            public.append(g)
        return dict(games=public,drives=list(drives.values()),cfg=cfg,
                    warnings=list(dict.fromkeys(messages)),pending=read_pending(self.state),
                    status=self.job.snapshot() if self.job else None)

    def request(self,route,body):
        if route in ('cover','online','reset-art'):
            row=self.rows.get(body.get('key'))
            require(row and not active(self),'Обнови список после переноса.')
            dest=cover_file(self,row)
            if route=='reset-art':
                dest.unlink(missing_ok=True)
                return {}
            if route=='online':
                raw,title=online_art(title_for(row['name']))
            else:
                raw=base64.b64decode(body.get('image',''),validate=True)
                title=title_for(row['name'])
            put_cover(dest,raw)
            return {'title':title}
        if route=='queue':
            return reserve_queue(self,body)
        if route=='window':
            return native_control(self,body.get('action'))
        if route=='status':
            return self.job.snapshot() if self.job else {}
        if route=='cancel':
            require(self.job and self.job.ticket==body.get('id'),'Не та операция.')
            self.job.cancel()
            return self.job.snapshot()
        if route=='pick':
            require(not active(self),'Дождись завершения.')
            value=self.choose()
            if not value:
                return {}
            p=Path(os.path.abspath(value))
            safe_root(p)
            self.choices[norm(p)]=str(p)
            return {'path':str(p)}
        if route in ('prepare','size'):
            with LOCK:
                require(not active(self),'Дождись завершения.')
                r=self.rows.get(body.get('key'))
                require(r and not r['error'],'Обнови список игр.')
                src=Path(r['path'])
                require(key(plain(src))==r['realID'],'Папка изменилась. Обнови список.')
                if route=='prepare':
                    selected=pick_target(r,self.cfg,body.get('target'))
                    src,home,dest,back=plan(selected,self.cfg,plans_for(self.cfg))
            with self.busy:
                if route=='size':
                    return quick_size(src, lambda: active(self))
                files=inventory(src)
            size=total(files)
            result=dict(size=size,count=len(files[1]))
            if route=='prepare':
                with LOCK:
                    require(not active(self) and self.rows.get(body.get('key')) is r,
                            'Обнови список и повтори.')
                    free=shutil.disk_usage(dest.anchor).free
                    reserve=max(256*MIB,4096*(len(files[0])+len(files[1])))
                    ticket=secrets.token_hex(16)
                    self.plans.clear()
                    self.plans[ticket]=(selected,time.monotonic(),files)
                    result['spaces']={}
                    for root in plans_for(self.cfg):
                        with contextlib.suppress(OSError):
                            result['spaces'][root.drive.upper()]=shutil.disk_usage(root.anchor).free
                    result.update(ticket=ticket,free=free,reserve=reserve,dest=str(dest),source=str(src))
            return result
        with LOCK:
            require(not self.closed and not active(self),'Сейчас выполняется перенос.')
            if route=='scan':
                return self.listing()
            if route=='save':
                cfg={k:body[k] for k in DEFAULTS}
                require(cfg['threads'] in (1,2,4,8,16) and type(cfg['threads']) is int
                        and type(cfg['bend']) is int and 0<=cfg['bend']<=160
                        and type(cfg['angle']) is int and 0<=cfg['angle']<=55
                        and type(cfg['depth']) is int and 20<=cfg['depth']<=180
                        and type(cfg['glint']) is int and 0<=cfg['glint']<=160
                        and type(cfg['shade']) is int and 15<=cfg['shade']<=80
                        and type(cfg['full']) is bool and type(cfg['wall']) is bool,'Ошибка параметров.')
                require(isinstance(cfg['extra'],list) and len(cfg['extra'])<=25,'Слишком много папок.')
                valid=set(self.choices)|{norm(p) for p in plans_for(self.cfg)}|{norm(p) for p in plans_for(DEFAULTS)}
                libs=plans_for(cfg)
                require(len(libs)==len(cfg['extra'])+2, 'Одна папка выбрана дважды.')
                for i,p in enumerate(libs):
                    require(norm(p) in valid and p.is_absolute() and '..' not in p.parts,'Используй окно выбора папки.')
                    require(all(not related(p,x) for x in libs[:i]), 'Вложенные библиотеки не допускаются.')
                    if i<2:
                        safe_root(p,missing=True)
                require(libs[0].drive.lower()!=libs[1].drive.lower(),'Выбери два разных диска.')
                atomic_json(self.settings,cfg)
                self.cfg=cfg
                return self.listing()
            if route=='start':
                require(WIN and body.get('agreed') is True, 'Требуется подтверждение.')
                require(not read_pending(self.state),'Сначала проверь незавершённый перенос.')
                token=body.get('ticket')
                require(token in self.plans,'Повтори проверку перед переносом.')
                row,when,snapshot=self.plans.pop(token)
                require(time.monotonic()-when<900, 'Подтверждение устарело.')
                self.plans.clear()
                if row is None:
                    self.job=MoveQueue(snapshot,self.cfg,self.state)
                else:
                    plan(row,self.cfg,plans_for(self.cfg))
                    self.job=Transfer(row,self.cfg,self.state)
                    self.job.expected=snapshot
                threading.Thread(target=self.job.run,name='GameShift.Transfer',daemon=False).start()
                return self.job.snapshot()
            if route=='ack':
                item=read_pending(self.state)
                require(item and item['id']==body.get('id') and body.get('checked') is True,
                        'Проверь журнал операции.')
                move_name(self.state/'pending.json', self.state/('reviewed-'+secrets.token_hex(8)+'.json'))
                self.job=None
                return self.listing()
            if route=='selftest':
                require(body.get('test') is True, 'Подтверди тест.')
                return {'message':self_test()}
            if route=='close':
                self.closed=True
                if self.ui:
                    threading.Timer(.5,self.ui.destroy).start()
                return {}
        raise Problem('Неизвестный запрос.')


class Handler(BaseHTTPRequestHandler):
    disable_nagle_algorithm=True  # Короткие обновления положения окна отправляем сразу.

    def log_message(self,*args):
        pass

    def send_data(self,mime,data):
        self.server.touched=time.monotonic()
        self.send_response(200)
        for k,v in [('Content-Type',mime),('Content-Length',str(len(data))),('Cache-Control','no-store'),
                    ('X-Content-Type-Options','nosniff'),('Referrer-Policy','same-origin'),
                    ('Cross-Origin-Resource-Policy','same-origin'),('X-Frame-Options','DENY'),
                    ('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                     "img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")]:
            self.send_header(k,v)
        self.end_headers()
        with contextlib.suppress(OSError):
            self.wfile.write(data)

    def route(self):
        s=self.server
        if self.headers.get('Host')!=s.host or not self.path.startswith(s.prefix):
            return None
        if self.headers.get('Sec-Fetch-Site','none') not in ('none','same-origin'):
            return None
        return self.path[len(s.prefix):].split('?')[0]

    def do_GET(self):
        route=self.route()
        if route=='':
            page=HTML
            if self.server.app.ui:
                page=page.replace('data-shell="web"','data-shell="native"',1)
            return self.send_data('text/html; charset=utf-8',page.encode('utf-8'))
        if route and route.startswith('art/'):
            row=self.server.app.rows.get(route[4:])
            if row:
                with contextlib.suppress(OSError,Problem,ValueError):
                    art=get_art(self.server.app,row)
                    if art:return self.send_data(*art)
            return self.send_data('image/png',b'')
        if route=='geometry' and self.server.app.ui:
            self.send_response(200)
            self.send_header('Content-Type','text/event-stream; charset=utf-8')
            self.send_header('Cache-Control','no-store')
            self.send_header('Connection','close')
            self.send_header('Cross-Origin-Resource-Policy','same-origin')
            self.end_headers()
            self.close_connection=True
            try:
                self.wfile.write(b'retry: 1400\n\n')
                self.wfile.flush()
                with contextlib.closing(window_samples(self.server.app)) as frames:
                    for sample in frames:
                        packet=': ping' if sample is None else 'data: '+json.dumps(sample,separators=(',',':'))
                        self.wfile.write((packet+'\n\n').encode('ascii'))
                        self.wfile.flush()
            except (OSError,ValueError):
                pass
            return
        if route=='wall' and self.server.app.cfg.get('wall'):
            photo=wallpaper()
            if photo:
                return self.send_data(*photo)
        self.send_error(404)

    def do_POST(self):
        route=self.route()
        if (route is None or self.headers.get('X-GameShift')!='local-v2' or
                self.headers.get('Origin') not in (None,'http://'+self.server.host) or
                self.headers.get_content_type()!='application/json'):
            return self.send_error(403)
        try:
            n=int(self.headers.get('Content-Length','0'))
            require(0<n<=(2*MIB if route=='cover' else 32768), 'Неверный размер запроса.')
            body=json.loads(self.rfile.read(n))
            require(isinstance(body,dict), 'Неверный запрос.')
            payload=dict(data=self.server.app.request(route,body))
        except Exception as exc:
            payload=dict(error=describe(exc))
        self.send_data('application/json; charset=utf-8',json.dumps(payload).encode('ascii'))


def server_for(app):
    s=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    s.app=app
    s.host='127.0.0.1:'+str(s.server_port)
    s.prefix='/glass/'+secrets.token_urlsafe(30)+'/'
    s.touched=time.monotonic()
    return s


def folder_window():
    import tkinter as tk
    from tkinter import filedialog
    root=tk.Tk()
    root.withdraw()
    try:
        root.attributes('-topmost',True)
        return filedialog.askdirectory(parent=root,mustexist=True,title='Папка, внутри которой находятся игры')
    finally:
        root.destroy()


def run_ui(app, browser):
    with server_for(app) as s:
        url='http://'+s.host+s.prefix
        threading.Thread(target=s.serve_forever,daemon=True).start()
        print('GameShift · Локальный адрес этого запуска:',url,flush=True)
        try:
            if not browser:
                try:
                    import webview
                    w=webview.create_window('GameShift',url,width=1190,height=860,min_size=(790,580),
                                            frameless=True,easy_drag=False,resizable=True,
                                            background_color='#13213b')
                    app.ui=w
                    def closing(*_):
                        with LOCK:
                            if active(app):
                                return False
                            app.closed=True
                            return True
                    def ready(*_):
                        capture_handles(app)
                    w.events.shown+=ready
                    w.events.closing+=closing
                    webview.start(gui='edgechromium',private_mode=True)
                    return
                except (Exception,SystemExit) as exc:
                    app.ui=None
                    app.handles=(0,0)
                    if not isinstance(exc,ImportError):
                        print('WebView2:',describe(exc))
            print('Дождись окончания переноса, прежде чем закрыть консоль. Выход — Ctrl+C.')
            webbrowser.open(url)
            while not app.closed:
                try:
                    if not active(app) and time.monotonic()-s.touched>1800:
                        break
                    fut=app.picker.get(timeout=.35)
                    try:
                        fut.set_result(folder_window())
                    except Exception as ex:
                        fut.set_exception(ex)
                except queue.Empty:
                    pass
                except KeyboardInterrupt:
                    if active(app):
                        with contextlib.suppress(Problem):
                            app.job.cancel()
                    else:
                        break
        finally:
            while active(app):
                time.sleep(.25)
            s.shutdown()


def self_test():
    require(WIN,'Этот тест предназначен для Windows.')
    test_base=Path.home()
    with tempfile.TemporaryDirectory(prefix='GameShift-check-',dir=test_base) as name:
        tmp=Path(name)
        a,b=tmp/'SSD',tmp/'HDD'
        a.mkdir()
        b.mkdir()
        cfg=dict(DEFAULTS,ssd=str(a),hdd=str(b),extra=[])
        game=a/'Тест & Game (1) % !'
        game.mkdir()
        (game/'empty').mkdir()
        (game/'files').mkdir()
        data=os.urandom(2*MIB)
        (game/'files'/'уровень.bin').write_bytes(data)
        (game/'zero').touch()
        c=tmp/'HDD2'
        c.mkdir()
        cfg['extra']=[str(c)]
        for returning,target in [(False,b),(True,c),(True,a)]:
            rows,_=list_games([a,b,c])
            require(len(rows)==1 and rows[0]['link']==returning,'Ошибка обнаружения тестовой игры.')
            job=Transfer(dict(rows[0],targetRoot=str(target)),cfg,tmp,testing=True)
            job.run()
            require(job.status['ok'],job.status['detail'])
            require((game/'files'/'уровень.bin').read_bytes()==data and (game/'empty').is_dir(),
                    'Содержимое контрольной папки не совпадает.')
            require(reparse(os.lstat(game))==(target!=a),'Ошибка проверки ссылки.')
            if target!=a:
                check_link(game,target/game.name)
        require(not list(b.iterdir()) and not list(c.iterdir()), 'Остатки в тестовых папках.')
    return 'OK · Robocopy, SHA-256, создание и переключение Junction, возврат тестовой папки.'


def main():
    parser=argparse.ArgumentParser(description='GameShift Glass')
    for key in ('browser','demo','self-test'):
        parser.add_argument('--'+key,action='store_true')
    args=parser.parse_args()
    if args.demo:
        with tempfile.TemporaryDirectory(prefix='GameShift-demo-') as path:
            page=Path(path)/'preview.html'
            page.write_text(HTML,encoding='utf-8')
            webbrowser.open(page.as_uri())
            input('Демо без доступа к играм. Enter для завершения…')
        return
    require(WIN,'Для переноса нужен Windows 10/11. Макет доступен с --demo.')
    if args.self_test:
        print(self_test())
        return
    import msvcrt
    STATE.mkdir(parents=True,exist_ok=True)
    with (STATE/'instance.lock').open('a+b') as handle:
        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
        except OSError:
            raise Problem('GameShift уже работает. Если вкладка закрыта, заверши прошлый запуск в консоли.')
        run_ui(App(), args.browser)


HTML = r'''<!doctype html>
<html lang="ru" data-shell="web"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='10' fill='%235580ee'/%3E%3Cpath d='M6 11h20l-5-5M26 21H6l5 5' stroke='white' stroke-linejoin='round' stroke-width='3' fill='none'/%3E%3C/svg%3E">
<title>GameShift</title><style>
@property --shine {syntax:"<angle>";inherits:false;initial-value:-55deg}
*{box-sizing:border-box}
[hidden]{display:none!important}
:root{--ink:#f7fbff;--muted:#c5d6e9;--line:rgba(227,242,255,.16);--blue:#8ad6ff;--mint:#69f3ce;--warn:#ffd293;--shade:.42;--mx:18%;--my:0%}
body{margin:0;color:var(--ink);font:15px/1.45 "Segoe UI Variable","Segoe UI",Arial,sans-serif;background:#101b37;min-height:100vh;letter-spacing:.02px;font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased}
#bg,#optics,#dark{position:fixed;inset:0;pointer-events:none;width:100%;height:100%}
#bg{z-index:-4;background:linear-gradient(130deg,#163d6b,#4f5c99 50%,#0b2444)}
#optics{z-index:-3}#dark{z-index:-2;background:rgba(3,10,26,.42);background:rgba(3,10,26,var(--shade))}
button,input,select{font:inherit;color:inherit}button{position:relative;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;background:transparent;border:0;padding:0;white-space:nowrap;line-height:1.2;font-size:14px;font-weight:600;transition:background .22s,transform .28s,box-shadow .3s,color .2s}
button:disabled{opacity:.52;cursor:default}button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid #aff6ff;outline-offset:3px}
svg{display:block;flex:none}button svg+span,button span+svg,.withIcon svg+span{margin-left:8px}button:hover:not(:disabled){filter:brightness(1.16)}
button:active:not(:disabled){transform:translateY(1px) scale(.97)}
h1,h2,h3,p{margin:0}h1{font-size:26px;letter-spacing:-.7px;font-weight:650}h2{font-size:22px;letter-spacing:-.5px;line-height:1.2}
small,.small{font-size:13px;color:var(--muted)}
main{max-width:1136px;width:92%;margin:auto;padding:26px 0 22px}
header,.flex,.spread,.group,.brand,.glassbtn,.modes,.search,.trackinfo,.game,.path,.tag,.withIcon,.ctl,.ops,.pair,footer,.actions{display:flex;align-items:center}
.spread,header,.trackinfo,.pair,footer{justify-content:space-between}
.group>*+*,.ops>*+*,.actions>*+*{margin-left:10px}
.brand{font-size:24px;letter-spacing:-.9px;font-weight:750}.brand b{color:#acdeff;font-weight:inherit}
.logo{margin-right:11px;width:39px;height:39px;display:grid;place-items:center;border-radius:13px;background:linear-gradient(145deg,#8fe5ff,#458aff 48%,#6e54d7);box-shadow:inset 0 1px 3px #ffffffbb,inset 0 -3px 4px #90dfff66,0 5px 16px #01102b55}
.demo{background:#ffdf9a1f;color:#ffe4ad;border:1px solid #ffdf9a50;font-size:12px;padding:4px 10px;border-radius:20px;margin-left:12px;letter-spacing:0;font-weight:600}
.square{width:41px;padding:0;flex:none}.bare{color:#d9ecff;padding:7px;border-radius:12px}.bare:hover{background:#fff1}
.track{height:9px;overflow:hidden;background:#05132870;box-shadow:inset 0 1px 2px #0004,0 1px 0 #ffffff32;border-radius:20px;margin:20px 0 11px}
.used{height:100%;background:linear-gradient(180deg,#ffffff45,transparent 75%),var(--c,var(--blue));border-radius:20px;box-shadow:0 0 12px #aee4ff38;transition:width .34s;min-width:0}
.trackinfo{font-size:13px;color:#e0eaf8}
.bar{margin-bottom:17px}.num{border-radius:10px;padding:3px 9px;margin-left:11px;background:#e6eeff20;color:#e7f2ff;font-weight:600;font-size:14px}
.search,.modes{border-radius:32px;height:42px;background:#0d193859;border-color:#ffffff49}
.modes{padding:4px}.modes button{border-radius:22px;padding:0 16px;height:32px;font-size:13px;color:#cfdef0;font-weight:550}
.modes button:hover{color:white}.modes .selected{background:linear-gradient(140deg,#ffffff3d,#ffffff21);box-shadow:0 2px 3px #070d2424,inset 0 0 0 1px #ffffff48,inset 0 1px 3px #fff3;color:white}
.search{width:204px;padding:0 14px;color:#cadbf1}.search input{padding:0 0 0 9px;outline:none;border:none;background:none;width:100%;min-width:0;color:white;font-size:14px}
.search input::placeholder{color:#cfdaeb}.search:focus-within{border-color:var(--blue)}
#library{background:linear-gradient(124deg,#ffffff0e,#a3b7ea04 70%,#d2dffc10),rgba(7,15,37,.53);overflow:hidden}
.grid{display:grid;grid-template-columns:minmax(0,1fr) 14% 15% 144px;gap:12px;align-items:center;padding:14px 23px}
.labels{padding-top:13px;padding-bottom:13px;color:#cedbf0;font-size:12px;font-weight:600;background:#ffffff06}
.labels span:last-child{text-align:right}.row{position:relative;border-top:1px solid var(--line);transition:background .15s}.row:hover{background:#d6e6ff0b}
.game{min-width:0}.cover{width:88px;height:53px;overflow:hidden;flex:none;border-radius:11px;box-shadow:0 0 0 1px #dce8ff44,0 4px 10px #0002;background:#203555;margin-right:16px}
.cover svg{width:100%;height:100%}.gameText{min-width:0;display:block;padding:0;text-align:left;overflow:hidden;border-radius:4px}
.name{font-size:16px;display:block;font-weight:615;letter-spacing:-.18px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.gameText:hover .name{color:#abdeff}.path{min-width:0;color:var(--muted);font-size:12px;line-height:1.5;margin-top:5px;font-weight:400}.path svg{color:#b6dbff;margin-right:6px}.path span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.size{font-size:14px;color:#eef6ff}.tag{display:inline-flex;background:#76b9ff21;color:#b1e6ff;padding:5px 10px;border-radius:10px;font-size:12px;font-weight:650}
.tag:before{content:'';width:6px;height:6px;background:currentColor;border-radius:50%;margin-right:7px}.tag.hdd{background:#57ecbf1b;color:#93f8d8}.tag.fail{background:#ffad7d13;color:#ffcb98}
.warning,#notice{color:var(--warn)}.good{color:var(--mint)}.muted{color:var(--muted)}
footer{color:#d1dff2;font-size:13px;padding:18px 4px;flex-wrap:wrap}footer button{font-size:13px}.note{font-size:13px;line-height:1.45;color:#d4e5f7}.withIcon{min-width:0}
#notice{background:#38271bd9;border:1px solid #ffdc9140;margin:13px 0;border-radius:15px;font-size:14px;padding:13px 16px;white-space:pre-line;overflow-wrap:anywhere}
.empty{text-align:center;padding:55px 20px;color:#d9e3f7}.empty strong{display:block;font-size:18px;margin-bottom:8px}
dialog{margin:auto;position:fixed;top:0;left:0;right:0;bottom:0;inset:0;background:linear-gradient(155deg,#ffffff14,#35588717),rgba(13,25,48,.94);border:1px solid #cedfff66;border-radius:26px;box-shadow:inset 0 1px 2px #fff5,0 28px 98px #0308238c;width:min(510px,94%);max-height:91vh;color:white;padding:23px 25px;backdrop-filter:blur(27px) saturate(125%);overflow:auto}
dialog::backdrop{background:rgba(2,7,23,.44);backdrop-filter:blur(6px)}
dialog p{margin:14px 0;color:#d9e5f3;line-height:1.52;font-size:14px;overflow-wrap:anywhere;white-space:pre-line}
dialog .game{margin:18px 0}dialog strong{min-width:0;overflow-wrap:anywhere;font-size:16px}dialog .spread{margin-bottom:12px}
.box{padding:4px 16px;background:#050e223d;border:1px solid #ffffff20;border-radius:17px;margin:10px 0}
.pair{padding:12px 0;font-size:14px}.pair+.pair{border-top:1px solid var(--line)}
.pair>div{min-width:0;overflow-wrap:anywhere}.pair>button,.pair>select{margin-left:12px;flex:none}.pair small{display:block;margin-bottom:3px;color:#b4cbe5}
.pair input[type=range]{width:135px}.actions{justify-content:flex-end;margin-top:20px;flex-wrap:wrap;row-gap:8px}
select{background:#283957;border:1px solid #ffffff42;padding:7px 10px;border-radius:11px}
label.check{display:flex;align-items:flex-start;font-size:14px;margin:17px 0}input[type=checkbox]{width:18px;height:18px;flex:none;margin:1px 10px 0 0}
input{accent-color:#7accff}#progress{margin:16px 0 22px;padding:17px 22px;border-radius:20px;background-color:#081e3cbf}
#progress .track{margin:13px 0}.busy .used{background:linear-gradient(90deg,#6ec6ff88,#affffbee,#6ec6ff88);background-size:230% 100%;animation:slide 1.4s infinite linear}
@keyframes slide{100%{background-position:230% 0}}
#progress .small{overflow-wrap:anywhere;white-space:pre-line}.progress-title{overflow-wrap:anywhere;min-width:0;margin-right:10px}
#toast{position:fixed;bottom:22px;left:50%;transform:translateX(-50%);border-radius:18px;color:white;background:#12243bf5;border:1px solid #ffffff40;box-shadow:0 8px 40px #03092275;font-size:14px;padding:14px 19px;max-width:92%;width:max-content;z-index:10;overflow-wrap:anywhere}
@media(max-width:890px){.grid{grid-template-columns:minmax(0,1fr) 13% 14% 112px;padding:14px;gap:8px}.move{min-width:107px;padding:0 11px}.cover{width:71px;height:46px;margin-right:11px}.disk{padding:17px}.disks{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.free{font-size:21px}.diskpic{width:40px;height:40px;margin-right:9px}.driveName{font-size:16px}.modes button{padding:0 13px}.search{width:154px}.tag{padding:5px 7px}}
@media(max-width:700px){main{width:93%;padding:17px 0}.brand{font-size:20px}.logo{width:34px;height:34px;margin-right:8px}.group>*+*,.ops>*+*{margin-left:6px}.demo{font-size:11px;margin-left:7px;padding:3px 7px}.hideMobile{display:none}
.glassbtn{height:37px;font-size:13px;padding:0 13px}.square,#refresh{width:37px;padding:0;flex:none}.disks{grid-template-columns:1fr;margin:18px 0 22px;gap:11px}.disk{padding:15px 16px}.track{margin:12px 0 6px}.trackinfo,.pathLabel{font-size:12px}.pathLabel{max-width:38vw}.bar{display:block;margin-bottom:13px}.bar .group{margin-top:12px}.modes button{padding:0 12px}.search{min-width:80px;flex:1}
h1{font-size:22px}.grid{grid-template-columns:1fr auto auto;gap:12px}.labels{display:none}.row .game{grid-column:1/-1}.labels+.row{border:0}.row .size{grid-column:2;grid-row:2}.row .where{grid-column:1;grid-row:2}.cover{width:76px;height:47px}.name{font-size:15px}.move{min-width:101px}.path{font-size:12px}.gameText{flex:1}footer{gap:9px}.note{font-size:12px}dialog{padding:18px}.btns{gap:6px}.tag{padding:4px 8px}}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}

.frame-tools{display:none}
#grab{display:flex;align-items:center;flex:1;align-self:stretch}
html[data-shell=native]{overflow-x:hidden;overflow-x:clip}
[data-shell=native] main{padding-top:0}
[data-shell=native] header{position:sticky;top:0;z-index:9;isolation:isolate;min-height:84px;user-select:none;-webkit-user-select:none}
[data-shell=native] .disks{margin-top:8px}
[data-shell=native] #grab{margin-left:calc(50% - 50vw);padding-left:calc(50vw - 50%);cursor:default;color:white}
[data-shell=native] #grab *{pointer-events:none}
[data-shell=native] header:before{content:"";position:absolute;z-index:-1;top:0;bottom:0;left:calc(50% - 50vw);right:calc(50% - 50vw);pointer-events:none;background:linear-gradient(180deg,#07132230,transparent);transition:background .16s,box-shadow .16s}
[data-shell=native] header.pinned:before{background:#0b152ada;box-shadow:0 1px 0 #ffffff24,0 8px 24px #04091924;-webkit-backdrop-filter:blur(19px);backdrop-filter:blur(19px)}
[data-shell=native] .frame-tools{display:flex;align-items:center;flex:none;margin-left:17px;padding-left:14px;position:relative}
.frame-tools:before{content:"";position:absolute;left:0;top:8px;bottom:8px;width:1px;background:#ffffff4a}
.frame-tools button{border-radius:50%;width:36px;height:36px;margin:0 1px;color:#eff8ff;text-shadow:0 1px 3px #010619aa}
.frame-tools svg{width:17px;height:17px;fill:none;stroke:currentColor;stroke-width:1.55;stroke-linecap:round;stroke-linejoin:round;filter:drop-shadow(0 1px 2px #01102970)}
.frame-tools button:hover{background:#edfaff24;box-shadow:inset 0 1px 1px #ffffff42,inset 0 -1px 2px #ffffff26}
.frame-tools #winClose:hover{background:#d23950;color:white}
.frame-tools #winClose:active{background:#ab253f}
.frame-tools #restoreMark,.zoomed #maxMark{display:none}.zoomed #restoreMark{display:block}
@media(max-width:700px){[data-shell=native] header{min-height:69px}[data-shell=native] .frame-tools{padding-left:5px;margin-left:6px}.frame-tools button{height:31px;width:31px;margin:0}}
@media(max-width:380px){[data-shell=native] .brand>span{display:none}}
/* A nested native scrollport leaves the wallpaper visible below the scroll track. */
html,body{height:100%;overflow:hidden}
#bg{z-index:-4}#dark{z-index:-3}#optics,#lite{z-index:-2}
#lite{position:fixed;top:0;left:0;width:100%;height:100%;pointer-events:none}
#scroll{position:fixed;top:0;left:0;width:100%;height:100%;inset:0;overflow:auto;overflow-x:hidden;outline:none;overscroll-behavior:contain}
#scroll,dialog{scrollbar-color:#d6ecff78 transparent;scrollbar-width:thin}
#scroll::-webkit-scrollbar,dialog::-webkit-scrollbar{background:transparent;width:8px}
::-webkit-scrollbar-track,::-webkit-scrollbar-track-piece,::-webkit-scrollbar-corner,::-webkit-scrollbar-button{background:transparent;box-shadow:none;border:0}
::-webkit-scrollbar-thumb{background:#deefff78;border-radius:20px;border:2px solid transparent;background-clip:padding-box}
::-webkit-scrollbar-thumb:hover{background:#e5f4ffce;background-clip:padding-box}
::-webkit-scrollbar-track{margin-block:14px}
body:after{content:"";pointer-events:none;position:fixed;z-index:11;top:0;right:0;bottom:0;left:0;border-radius:var(--rimRadius,12px);box-shadow:inset 0 1px 1px #ffffff61,inset 0 -1px 2px #c5e1ff52,inset 1px 0 2px #a5ceff26,inset -1px 0 2px #d4f4ff38}
.zoomed body:after{border-radius:0}
[data-shell=native] header:not(.pinned):before{background:none}
[data-shell=native] header.pinned:before{top:0;background:linear-gradient(#0b152a77,#10192fbb);left:-10px;right:-10px;border-radius:0 0 24px 24px;backdrop-filter:saturate(130%) blur(17px)}
.brand,h1,.free,.pathLabel,.driveName,.trackinfo,.row,.labels,footer,.frame-tools button{text-shadow:0 1px 4px #01081794,0 1px 12px #02061a55}
.modes{position:relative;isolation:isolate}
.modes .selected{background:none;box-shadow:none}
.modes:before{content:"";position:absolute;top:4px;left:0;height:32px;width:var(--pillW,0px);transform:translateX(var(--pillX,4px)) scaleX(var(--stretch,1));border-radius:24px;box-shadow:inset 0 1px 1px #ffffffb3,inset 0 0 0 1px #eef9ff6b,inset 0 -2px 4px #dcf4ff45,0 2px 8px #00102c4a;background:linear-gradient(154deg,#e6f4ff4a,#daeeff18 63%,#b1daff46);transition:transform .48s cubic-bezier(.22,1.3,.27,1),width .36s;z-index:-1}
dialog{background:linear-gradient(130deg,#ffffff14,#35588709),#09132acc;border-color:#e3f4ff80;box-shadow:inset 0 1px 2px #fff8,inset 0 -2px 4px #a5d6ff5e,0 30px 90px #030a2280;backdrop-filter:saturate(135%) blur(17px)}
dialog::backdrop{background:#02091c39;backdrop-filter:none}
.pair output{margin-left:7px;min-width:43px;display:inline-block;font-variant-numeric:tabular-nums;color:#c5e8ff}
@media (prefers-reduced-motion:reduce){.glassbtn:hover:not(:disabled),.glassbtn:active:not(:disabled){transform:none}.modes:before{transition:none}}
@media (forced-colors:active){.modes .selected{outline:2px solid Highlight}#scroll,dialog{scrollbar-color:auto}}
.tuning{display:flex;align-items:center;justify-content:flex-end;gap:4px}
.tuning input[type=range]{margin:0;cursor:pointer}
.tuning output{text-align:right}
@media(max-width:700px){#demoWall{padding:0;width:37px}.tuning input[type=range]{width:clamp(72px,23vw,128px)}}
@media(max-width:430px){.demo{display:none}.tuning output{margin-left:0;min-width:36px;font-size:12px}.pair:has(.tuning){flex-wrap:wrap;row-gap:7px}}
/* Translucent volume widgets. The wallpaper supplies the colour of the body. */
.panel,.modes,.search{border:1px solid #fcffff3b;border-top-color:#ffffff69;box-shadow:0 6px 22px -6px #000b292c,inset 0 1px 1px #ffffff12,inset 0 -1px 1px #ffffff16;background:#14203942;backdrop-filter:none;-webkit-backdrop-filter:none}
.panel{border-radius:29px;position:relative}
.panel:before{content:"";position:absolute;inset:0;border-radius:inherit;pointer-events:none;background:radial-gradient(300px circle at var(--mx,20%) var(--my,12%),#effaff18,transparent 90%)}
.disks{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(305px,100%),1fr));gap:16px;margin:27px 0 29px}
.disk{--c:#9edbff;display:flex;justify-content:space-between;align-items:stretch;min-width:0;padding:19px 23px 20px;gap:12px;background:linear-gradient(130deg,#f3f8ff0e,transparent 72%),#1015281a;text-shadow:0 1px 5px #040d237a}
.disk.hdd{--c:#8bf2da}.disk.extra{--c:#d2c2ff}
.volume,.volumeRight{min-width:0;display:flex;flex-direction:column;align-items:flex-start}
.volumeRight{align-items:flex-end;justify-content:space-between;flex:0 1 43%;min-width:80px}
.driveName{display:flex;align-items:center;font-size:16px;line-height:21px;font-weight:600;letter-spacing:-.24px;gap:8px;white-space:nowrap}
.driveName svg{color:var(--c)}
.pathLabel{max-width:100%;font-size:13px;font-weight:450;line-height:21px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#f1f5ffdd}
.free{font-weight:450;letter-spacing:-1.6px;font-size:clamp(31px,3.15vw,39px);line-height:1.15;margin:23px 0 3px;white-space:nowrap}
.free span{font-size:.58em;font-weight:500;letter-spacing:-.6px}
.capacity{font-size:13px;letter-spacing:-.12px;color:#f3f7ffdf;line-height:19px;white-space:nowrap}
.dial{width:80px;height:80px;position:relative;display:grid;place-content:center;text-align:center;line-height:1.1;margin-top:8px}
.dial svg{width:100%;height:100%;position:absolute;inset:0;top:0;left:0;stroke-width:5.7px;color:var(--c);transform:translateZ(0)}
.dial strong{letter-spacing:-.45px;font-weight:580;font-size:19px}.dial strong small{font-size:13px;color:inherit;margin-left:1px}
.dial span{margin-top:3px;color:#e5edfcda;font-size:11px}
#library{background:linear-gradient(140deg,#07112854,#080e2238);overflow:hidden}
#library .labels{background:transparent;color:#e5eeffce;font-weight:500;padding:15px 23px 11px}
#library .row{border:0;min-height:80px}#library .row:after{content:"";position:absolute;top:0;left:23px;right:23px;height:1px;background:#ffffff20;pointer-events:none}
#library .tag{background:none;padding:0;letter-spacing:.1px;font-weight:550}
#library .tag:before{width:7px;height:7px}
#library .name{font-weight:580}#library .cover{border-radius:13px;box-shadow:0 2px 6px #030c171f,0 0 0 1px #ffffff26}
#library .path{color:#e0e9fbce}
#progress{background-color:#081e3c69}
#count{background:#ffffff17;border-radius:99px;color:#eef6ff;font-size:13px;padding:3px 9px}
.modes,.search{background:#07122540}
body:after{box-shadow:inset 0 1px 1px #ffffff4d,inset 0 -1px 1px #c5e1ff3d,inset 1px 0 2px #a5ceff20,inset -1px 0 2px #d4f4ff2e}
@media(min-width:1000px){.disks.trio{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media(max-width:1120px){.disk{padding:18px 19px}.dial{width:72px;height:72px}.volumeRight{min-width:72px}.free{font-size:31px}}
@media(min-width:701px) and (max-width:999px){.disks.trio{grid-template-columns:repeat(2,minmax(0,1fr))}.trio .disk:last-child{grid-column:1/-1}}
@media(max-width:700px){.disks{grid-template-columns:1fr;gap:12px}.disk{padding:15px 19px}.free{margin-top:10px;font-size:29px}.dial{width:62px;height:62px}.dial strong{font-size:16px}.dial span{font-size:10px}#library .row:after{left:16px;right:16px}}
@media(max-width:365px){.volumeRight{min-width:53px}.free{font-size:26px}.capacity{font-size:12px}}
/* Adapted from the user's Generate button. Keep the shadow outside the moving face. */
@property --angle-1{syntax:"<angle>";inherits:false;initial-value:-75deg}
@property --angle-2{syntax:"<angle>";inherits:false;initial-value:-45deg}
.button-wrap{
 --time:400ms;--ease:cubic-bezier(.25,1,.5,1);
 position:relative;display:inline-flex;flex:none;align-items:center;justify-content:center;
 pointer-events:none;isolation:isolate;border-radius:999px;font-size:14px;
 transition:transform var(--time) var(--ease)
}
.move-slot{justify-self:end}
/* Silhouette, glints and text are separate. No mask subtraction or half-pixel outlines. */
.button-wrap .glassbtn{
 --tone:72,143,242;--deep:25,64,132;--ray:171,223,255;
 position:relative;display:inline-flex;align-items:center;justify-content:center;isolation:isolate;
 color:#f8fcff;font-weight:600;letter-spacing:-.24px;font-size:1em;line-height:1.2;
 height:41px;min-height:38px;border:0;border-radius:999px;overflow:visible;
 padding:0;background:transparent;pointer-events:auto;-webkit-tap-highlight-color:transparent;
 transition:transform .39s cubic-bezier(.18,1.18,.25,1),opacity .24s
}
.button-wrap .move{height:39px;min-width:118px}
.button-wrap .move.tight{height:36px;min-height:36px}
.glassbtn:before,.glassbtn:after,.button-face:after{
 content:"";position:absolute;inset:0;left:0;right:0;top:0;bottom:0;
 pointer-events:none;border-radius:inherit
}
.glassbtn:before{
 z-index:-1;
 background:radial-gradient(ellipse at 75% 124%,rgba(var(--ray),.49),transparent 54%),
   radial-gradient(ellipse at 18% -16%,rgba(var(--ray),.4),transparent 58%),
   linear-gradient(147deg,rgba(var(--tone),.58),rgba(var(--deep),.6) 58%,rgba(var(--tone),.46));
 box-shadow:inset 0 2px 4px rgba(var(--ray),.33),inset 0 -3px 6px rgba(var(--tone),.38),
     inset 1px 0 3px #ffffff42,inset -1px 0 3px #d4efff38,0 3px 7px #02061742,0 0 9px rgba(var(--tone),.12);
 filter:blur(.48px);
 transition:filter .3s,box-shadow .3s,opacity .32s
}
.glassbtn:after{
 z-index:-1;
 background:radial-gradient(ellipse 42% 5% at 32% 1.6%,#fff9,transparent),
            radial-gradient(ellipse 37% 7% at 71% 98%,rgba(var(--ray),.78),transparent),
            radial-gradient(ellipse 4% 37% at 1% 55%,#fff6,transparent),
            radial-gradient(ellipse 4% 31% at 99% 41%,#fff5,transparent);
 filter:blur(.82px);opacity:.86;transition:opacity .32s
}
.button-face{
 position:relative;display:inline-flex;align-items:center;justify-content:center;isolation:isolate;
 height:100%;width:100%;padding:0 1.32em;border-radius:inherit;pointer-events:none;
 text-shadow:0 1px 3px #001c46a8,0 2px 6px #001e464f;user-select:none;transition:text-shadow .28s
}
.button-face:after{
 z-index:-1;--angle-2:-46deg;
 background:linear-gradient(var(--angle-2),transparent 28%,#ffffff24 47%,#fff0 64%) 0% 50% / 230% 160% no-repeat;
 filter:blur(1.7px);transition:background-position .54s var(--ease),--angle-2 .4s var(--ease)
}
.button-shadow{position:absolute;left:12%;right:12%;top:67%;height:28%;border-radius:100%;
 z-index:-1;filter:blur(6px);background:#010a2447;pointer-events:none;transition:opacity .35s}
.button-wrap .square .button-face{padding:0}
.button-wrap .glassbtn:hover:not(:disabled){filter:none;transform:translateX(var(--pull,0)) scale(.982)}
.glassbtn:hover:not(:disabled):before{filter:blur(.46px) brightness(1.18) saturate(1.12);
 box-shadow:inset 0 3px 4px #04184233,inset 0 -2px 5px rgba(var(--ray),.54),inset 0 0 3px #fff7,0 2px 6px #02061729,0 0 15px rgba(var(--tone),.23)}
.glassbtn:hover:not(:disabled) .button-face:after{background-position:76% 50%}
.glassbtn:hover:not(:disabled):after{opacity:1}
.glassbtn:hover:not(:disabled)+.button-shadow{opacity:.55}
.button-wrap .glassbtn:active:not(:disabled){transform:translateY(1px) scale(.964,.905);transition-duration:.11s}
.glassbtn:active:not(:disabled):before{box-shadow:inset 0 3px 6px #00143470,inset 0 -3px 5px rgba(var(--ray),.55),0 3px 3px rgba(var(--ray),.33)}
.glassbtn:active:not(:disabled) .button-face:after{background-position:96% 35%;--angle-2:-17deg}
.glassbtn:disabled+.button-shadow{opacity:.16}
.button-wrap .primary{--tone:43,150,255;--deep:13,82,211}
.button-wrap .danger{--tone:237,77,102;--deep:146,25,60;--ray:255,185,175}
.button-wrap .move.up{--tone:34,153,255;--deep:19,85,191;--ray:135,225,255}
.button-wrap .move.down{--tone:12,200,163;--deep:0,113,109;--ray:131,255,227}
.button-wrap .move[data-tone="2"]{--tone:158,109,254;--deep:95,53,184;--ray:226,196,255}
.button-wrap .move[data-tone="3"]{--tone:250,132,67;--deep:164,65,21;--ray:255,219,168}
.button-wrap .move[data-tone="4"]{--tone:250,103,179;--deep:173,34,114;--ray:255,187,226}
@media(max-width:700px){.ops .button-face span{margin-left:0}}
.ops .button-wrap[hidden]+.button-wrap{margin-left:0}
.pair>.button-wrap{margin-left:10px}
@supports not selector(:has(button:active)){.button-wrap .glassbtn:active:not(:disabled){transform:rotateX(25deg) scale(.975)}}
@media(max-width:890px){.button-wrap .move{min-width:101px}.button-face{padding-inline:1em}.button-wrap{font-size:13px}}
@media(max-width:700px){.button-wrap .glassbtn{height:37px;min-height:37px}.ops .button-face{padding:0}}
@media (prefers-reduced-motion:reduce){.button-wrap,.button-wrap .glassbtn{transform:none!important}.button-wrap *:after{transition:none!important}}
#grab.pan{cursor:grab;user-select:none;touch-action:none}
#grab.pan:active{cursor:grabbing}
#grab.pan *{pointer-events:none}
/* Volume cards and cover library */
:root{--blue:#82d5ff;--mint:#77e8ce}
button:focus:not(:focus-visible){outline:none}
button:focus-visible,.disk:focus-visible{outline:2px solid #cce9ff;outline-offset:3px}
#scroll main{animation:appear .38s ease-out}
@keyframes appear{from{opacity:.3}to{opacity:1}}
.logo{border-radius:14px;background:radial-gradient(ellipse at 32% -10%,#ffffffcc,transparent 36%),linear-gradient(145deg,#86f5ff,#369afa 38%,#565ff3 80%,#beabff);box-shadow:inset 0 1px 3px #fff9,inset 0 -3px 4px #d4ceff66,0 6px 12px #14244b70}
.frame-tools:before{display:none}.frame-tools button{transition:background .28s,box-shadow .3s}
[data-shell=native] .frame-tools{margin-left:21px;padding-left:9px}
#refresh.working svg{animation:rotate .9s linear infinite}
@keyframes rotate{to{transform:rotate(360deg)}}
.driveGroup{position:relative}
#traffic{position:absolute;pointer-events:none;overflow:visible;top:0;left:0;width:100%;height:100%;stroke-width:2;fill:none;stroke-linecap:round}
.stream{stroke-dasharray:6 94;animation:travel 1.4s linear infinite;filter:drop-shadow(0 0 3px var(--from))}
@keyframes travel{to{stroke-dashoffset:-100}}
.disk{cursor:pointer;isolation:isolate;padding:18px 22px 19px;transition:box-shadow .3s,border-color .3s;user-select:none;background:linear-gradient(115deg,#e7f0ff08,transparent 80%),#05132a24}
.disk:after{content:"";position:absolute;inset:0;top:0;left:0;width:100%;height:100%;border-radius:inherit;background:radial-gradient(ellipse at top left,var(--c),transparent 80%);opacity:.14;z-index:-1;transition:opacity .35s}
.disk:hover:after,.disk[aria-pressed=true]:after{opacity:.28}
.disk:hover,.disk.running,.disk[aria-pressed=true]{border-color:var(--c);box-shadow:0 10px 24px -11px #0204156b,inset 0 1px 6px #ffffff38}
.driveName{padding-left:45px;height:21px;position:relative;font-size:17px}
.driveName svg{position:absolute;left:0;top:1px;width:36px;height:36px;padding:6px;border-radius:12px;background:#ffffff10;box-shadow:inset 0 1px 1px #ffffff59,inset 0 0 0 1px #ffffff14}
.pathLabel{padding-left:45px;font-size:12px;line-height:18px;color:#e6eeffde}
.volume{flex:1}.volumeRight{flex:0 0 85px;justify-content:center;align-items:flex-end}
.free{font-size:clamp(28px,2.77vw,38px);font-weight:550;margin-top:16px;letter-spacing:-1.35px}
.free span{font-size:.58em}
.dial{margin:0;width:84px;height:84px}.dial svg{stroke-width:6.7px}.arc{filter:drop-shadow(0 0 2px #c0e8ff40)}.dial span{font-size:12px}
.capacity{font-size:12px}
#library{background:linear-gradient(135deg,#0b142754,#0e132649),#080f2028;padding:0 8px 8px}
#library .grid{padding:12px 15px}
#library .row{border:0;border-radius:20px;transition:background .28s,box-shadow .3s}
#library .row:after{display:none}#library .row:hover,#library .row:focus-within{background:#e5f2ff13;box-shadow:inset 0 1px 1px #ffffff21,inset 0 -1px 1px #f2faff09}
#library .tag{color:var(--where)}.cover{transition:transform .39s cubic-bezier(.2,1.3,.3,1)}
.cover img{display:block;width:100%;height:100%;object-fit:cover}
.row:hover .cover{transform:scale(1.055)}
#library .name{font-weight:600;letter-spacing:-.24px}
#library .labels{padding:16px 15px 8px}
.move-slot.tightSlot{padding-bottom:17px}
.shortfall{position:absolute;top:calc(100% + 5px);color:#ffe0a6;font-size:11px;letter-spacing:0;font-weight:450;text-shadow:0 1px 2px #001a}
.modes{touch-action:pan-y}.modes.dragging:before{transition:none;--stretch:1.13}
.modes:before{background-color:color-mix(in srgb,var(--selected) 12%,transparent)}
.search{width:clamp(210px,21vw,290px)}
.coverTools{display:flex;align-items:center;flex-wrap:wrap;gap:3px}
.coverTools button{font-size:13px;color:#acdfff}
dialog{background:linear-gradient(145deg,#ffffff11,#abbcff05),#0b172ee6;border:1px solid #ffffff47}
dialog[open]{animation:openGlass .35s cubic-bezier(.22,1.15,.42,1)}
dialog.settings{transform-origin:90% 0}
@keyframes openGlass{from{opacity:.05;transform:scale(.88) translateY(-13px)}to{opacity:1;transform:none}}
dialog.planning{width:min(630px,95vw);padding:24px 27px;background:linear-gradient(155deg,#1d3552ee,#101a2fee 74%);box-shadow:0 20px 70px #02061666,inset 0 1px 2px #fff5}
dialog::backdrop{background:#03071259;backdrop-filter:blur(4px)}
.incoming,.step,.candidate,.candidate label{display:flex;align-items:center}
.incoming{padding:12px 0 17px;border-bottom:1px solid #ffffff20}
.incoming>div,.candidate span,.step>div{min-width:0}
.incoming small,.step small,.candidate small,.budgets small{display:block;color:#cedff4;font-size:12px;margin-top:3px;overflow-wrap:anywhere}
.gap{text-align:right;margin-left:auto;flex:none;padding-left:12px}
.gap b{font-size:19px;color:#ffdd9e}
.budgets{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:15px 0 19px}
.budgets>div{border:1px solid #ffffff20;background:#ffffff09;border-radius:15px;padding:9px 14px}
.budgets b{font-size:18px;font-weight:580}.budgets .over{background:#ee6e5612;border-color:#ffc98c6b;color:var(--warn)}
.planHead{font-size:15px}.planHead .bare{color:#a7dfff;padding:3px 6px}
.choices{max-height:34vh;overflow:auto}
.candidate{padding:10px;border:1px solid transparent;border-radius:15px;margin-bottom:4px;background:#060f232b}
.candidate.picked{background:#64b7ff1f;border-color:#a6d8ff57}
.candidate label{flex:1;min-width:0;cursor:pointer;margin-right:10px}
.candidate input{flex:none}.candidate .cover{width:60px;height:39px;border-radius:9px;margin-right:11px}
.candidate b{font-size:14px;font-weight:570;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:block}
.candidate select{max-width:130px;font-size:13px;padding:7px 10px;border-radius:11px;background:#ffffff0b}
select option{background:#18283e;color:white}
#advice{margin:12px 0 6px;font-size:14px;line-height:1.45}
.step{padding:13px 0;gap:13px}.step+.step{border-top:1px solid #fff2}
.step>b{display:grid;place-items:center;flex:none;border-radius:100%;background:#76baff21;color:#b1dfff;width:28px;height:28px;margin-right:10px}
.step>span{margin-left:auto;white-space:nowrap;font-size:14px}
#meta{max-height:140px;overflow:auto}
@media(max-width:1060px){.disk{padding:16px}.dial{width:74px;height:74px}.volumeRight{flex-basis:74px}.free{font-size:28px}.capacity{font-size:12px}.search{width:180px}}
@media(max-width:700px){.disk{padding:15px 20px}.free{margin-top:11px}.search{width:auto}.move-slot{grid-row:2;grid-column:3}#library .grid{padding:12px 8px}#library{padding:0 5px 5px}.modes button{padding:0 10px}.planning .cover{display:none}dialog.planning{padding:18px}.gap b{font-size:16px}.candidate{padding:9px 6px}.candidate select{width:95px}.gap{max-width:43%}.step strong{font-size:14px}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important}.button-wrap .glassbtn:hover:not(:disabled),.row:hover .cover{transform:none}}

#title:focus{outline:none}
.choices,#meta{scrollbar-color:#d6ecff78 transparent;scrollbar-width:thin}
#library .move .shortfall{white-space:nowrap;pointer-events:none}
.candidate input{appearance:none;display:grid;place-items:center;cursor:pointer;width:19px;height:19px;background:#c9e6ff10;border:1px solid #d6f0ff70;border-radius:6px;transition:background .22s}
.candidate input:checked{background:#96d8ff;box-shadow:0 1px 5px #0f172840,inset 0 1px 2px #fff9}
.candidate input:checked:after{content:"";width:5px;height:10px;border:solid #14233a;border-width:0 2px 2px 0;transform:translateY(-1px) rotate(45deg)}
.candidate input:disabled{opacity:.42;cursor:default}
@media (forced-colors:active){.candidate input{appearance:auto}}
/* Tints remain visible on dark or neutral wallpapers. */
.disk{--tint:32,140,255;--base:11,50,118;--crown:120,221,255}
.disk.hdd{--tint:0,201,156;--base:2,75,79;--crown:120,255,217}
.disk.extra{--tint:153,94,255;--base:63,33,124;--crown:215,176,255}
.disk[data-tone="3"]{--tint:248,130,58;--base:94,43,12;--crown:255,203,127}
.disk[data-tone="4"]{--tint:237,85,159;--base:103,16,71;--crown:255,174,217}
.panel,.search,.modes{border:1px solid transparent;
 box-shadow:inset 0 1px 3px #d9eaff30,inset 0 -2px 5px #94dfff17,0 7px 19px -8px #000b2939}
.disks .disk{
 background:radial-gradient(ellipse at 0% 7%,rgba(var(--tint),.32),transparent 70%),
   radial-gradient(ellipse at 100% 105%,rgba(var(--tint),.3),transparent 60%),
   linear-gradient(123deg,rgba(var(--base),.41),rgba(var(--base),.21));
 box-shadow:inset 0 2px 4px rgba(var(--crown),.25),inset 0 -3px 8px rgba(var(--tint),.22),
    inset 1px 0 3px rgba(var(--crown),.21),0 8px 20px -9px #00091d61;
 border-color:transparent;border-radius:30px
}
.disks .disk:after{
 opacity:.62;top:0;left:0;width:100%;height:100%;
 background:radial-gradient(ellipse 43% 5px at 28% 0%,rgba(var(--crown),.75),transparent),
            radial-gradient(ellipse 40% 7px at 76% 100%,rgba(var(--crown),.6),transparent),
            linear-gradient(145deg,rgba(var(--tint),.18),transparent 62%);
 filter:blur(1px)
}
.disk .driveName svg{color:var(--c);background:rgba(var(--tint),.19);box-shadow:inset 0 1px 3px rgba(var(--crown),.4),0 2px 6px #05102822}
.disks .disk:hover:after,.disks .disk[aria-pressed=true]:after{opacity:1}
.disks .disk:hover,.disks .disk.running,.disks .disk[aria-pressed=true]{
 border-color:rgba(var(--crown),.32);
 box-shadow:inset 0 2px 6px rgba(var(--crown),.36),inset 0 -2px 9px rgba(var(--tint),.32),0 2px 19px -4px rgba(var(--tint),.33)}
.disk .arc{filter:drop-shadow(0 0 3px rgba(var(--crown),.32))}
#library{background:linear-gradient(145deg,#071d3b52,#0c102847)}
.lite #library{background:linear-gradient(145deg,#071d3b84,#0c102881);backdrop-filter:blur(5px) saturate(124%)}
.lite .disk{backdrop-filter:blur(1.25px) saturate(125%)}
.search,.modes{background:linear-gradient(143deg,#15448844,#1426503b)}
.modes:before{background:linear-gradient(141deg,#488ff085,#2d66d046);box-shadow:inset 0 2px 4px #bdeaff59,inset 0 -2px 4px #b4eaff44,0 3px 7px #06133849}
@media(prefers-reduced-motion:reduce){.button-wrap .glassbtn:active:not(:disabled){transform:none}}
#demoLines[aria-pressed=true]{--tone:14,195,174;--deep:0,100,100;--ray:136,255,229}
@media(max-width:890px){#demoLines{width:37px}#demoLines .button-face{padding:0}#demoLines .hideMobile{display:none}}
@media(max-width:470px){html[data-shell=web] .ops>*+*{margin-left:5px}}
@media(max-width:348px){html[data-shell=web] .brand .logo{display:none}}
/* Only tint and residual light are painted by CSS. The virtual pane below
   each element provides its actual refraction and directional highlights. */
:root{--ink:#f7fbff;--muted:#d0dfec;--line:#c9e6ff1b;--blue:#8adeff;--mint:#84f7d8}
body{font-family:"Segoe UI Variable Text","Segoe UI",Arial,sans-serif}
body:after{box-shadow:inset 0 0 3px #def2ff26}
.brand{font-weight:680;letter-spacing:-.92px}.brand b{color:#abddff}
.logo{background:radial-gradient(ellipse at 29% 0%,#d1ffffa8,transparent 38%),linear-gradient(145deg,#59ddff,#1984f3 51%,#6958ee);box-shadow:inset 0 1px 3px #fff9,inset 0 -3px 6px #cbddff7a,0 5px 16px #04275a55}
.disks{gap:18px}
.disks .disk{border:0;border-radius:33px;padding:21px 24px;
 background:radial-gradient(120% 126% at 2% 0%,rgba(var(--tint),.32),transparent 79%),
            radial-gradient(92% 120% at 101% 110%,rgba(var(--tint),.22),transparent 82%),
            linear-gradient(126deg,rgba(var(--base),.4),rgba(var(--base),.17));
 box-shadow:inset 0 1px 5px rgba(var(--crown),.19),inset 0 -4px 11px rgba(var(--tint),.13),0 11px 22px -12px #020d25a6}
.disks .disk:after{background:radial-gradient(ellipse 70% 37% at 33% -10%,rgba(var(--crown),.52),transparent),radial-gradient(ellipse 44% 17% at 71% 108%,rgba(var(--crown),.5),transparent);opacity:.5}
.disk:before{background:radial-gradient(200px circle at var(--mx,20%) var(--my,12%),rgba(var(--crown),.14),transparent 100%)}
.disks .disk[aria-pressed=true],.disks .disk.running,.disks .disk:hover{box-shadow:inset 0 1px 6px rgba(var(--crown),.44),inset 0 -4px 12px rgba(var(--tint),.34),0 7px 25px -10px rgba(var(--tint),.64)}
.disk .driveName svg{border-radius:13px;width:38px;height:38px;padding:7px;top:0;background:linear-gradient(145deg,rgba(var(--crown),.16),rgba(var(--tint),.12));color:var(--c);box-shadow:inset 0 1px 2px rgba(var(--crown),.55),inset 0 -2px 6px rgba(var(--tint),.17),0 3px 9px #0e1e3822}
.driveName,.pathLabel{padding-left:49px}.driveName{font-weight:620}.free{margin-top:17px;font-weight:580;letter-spacing:-1.6px}
.free span{font-size:.54em;letter-spacing:-.3px}.capacity{font-size:13px;color:#ebf6ffdf}
.dial{width:85px;height:85px}.dial:before{content:'';position:absolute;inset:5px;border-radius:50%;background:radial-gradient(ellipse at 41% 30%,rgba(var(--crown),.15),rgba(var(--base),.26) 72%);box-shadow:inset 0 0 12px rgba(var(--base),.28)}
.dial strong,.dial span{position:relative}.dial svg{stroke-width:6.25px}.dial .arc{filter:drop-shadow(0 1px 3px rgba(var(--tint),.55))}
.search,.modes{box-shadow:inset 0 1px 4px #d1edff24,0 5px 15px -6px #000c253b;background:linear-gradient(145deg,#22538932,#00133144)}
.modes:before{background:linear-gradient(155deg,#8cdcff40,#3e8eff26 63%,#92d8ff3b);box-shadow:inset 0 1px 3px #eef9ff6b,inset 0 -2px 4px #9accff44,0 1px 5px #06133849}
#library{background:linear-gradient(136deg,#08193569,#070e225e);border-radius:31px;box-shadow:inset 0 1px 4px #d4efff27,inset 0 -3px 8px #9ecaff14,0 13px 28px -17px #030e26cc}
#library .labels{padding-top:17px;padding-bottom:9px;color:#d9ecffe3;font-size:12px}
#library .row{border-radius:20px;min-height:77px}
#library .row:hover,#library .row:focus-within{background:linear-gradient(100deg,#a3d8ff12,#e7f7ff14)}
#library .cover{box-shadow:0 3px 8px #020c212b,inset 0 1px 3px #fff2}
#library .path{color:#daeaffc7}.size{font-variant-numeric:tabular-nums}.unknown{opacity:.55}
#library .tag{font-size:12px;line-height:24px;padding:0 10px;border-radius:99px;background:#a9d8ff0b}
#library .tag:before{box-shadow:0 0 7px currentColor}
#library.compactSizes .size,#library.compactSizes .labels>span:nth-child(2){display:none}
@media(min-width:701px){#library.compactSizes .grid{grid-template-columns:minmax(0,1fr) minmax(112px,19%) 144px}}
.glassbtn:before{
 background:radial-gradient(ellipse at 77% 135%,rgba(var(--ray),.57),transparent 55%),
            radial-gradient(ellipse at 9% -28%,rgba(var(--ray),.49),transparent 54%),
            linear-gradient(147deg,rgba(var(--tone),.58),rgba(var(--deep),.56) 57%,rgba(var(--tone),.51));
 box-shadow:inset 0 2px 5px rgba(var(--ray),.21),inset 0 -3px 6px rgba(var(--tone),.31),
            0 4px 9px #02061739,0 0 10px rgba(var(--tone),.08);filter:blur(.63px)
}
.glassbtn:after{opacity:calc(.49 * var(--glint,1));filter:blur(1px)}
.button-wrap .move{min-width:118px;height:40px}
.button-wrap .move.up{--tone:43,161,255;--deep:10,92,196;--ray:145,230,255}
.button-wrap .move.down{--tone:2,193,166;--deep:2,103,103;--ray:125,255,219}
.button-wrap .move[data-tone="2"]{--tone:145,112,255;--deep:82,47,181;--ray:221,200,255}
.button-face:after{background:linear-gradient(var(--angle-2),transparent 31%,#ffffff22 49%,transparent 65%) 0% 50% / 230% 160% no-repeat}
.button-wrap .glassbtn:hover:not(:disabled){transform:translateX(var(--pull,0)) scale(.986)}
.glassbtn:hover:not(:disabled):before{filter:blur(.56px) brightness(1.13) saturate(1.15)}
.button-wrap .glassbtn:active:not(:disabled){transform:translateY(1px) scale(.964,.92)}
.lite .disk{backdrop-filter:saturate(132%) blur(1px)}
.lite #library{background:linear-gradient(145deg,#071d3b88,#0c102898);backdrop-filter:blur(4px) saturate(123%)}
dialog,dialog.planning{background:radial-gradient(ellipse at 10% -19%,#319bff32,transparent 54%),linear-gradient(145deg,#112444df,#080e21ea);box-shadow:inset 0 1px 3px #e6f4ff4a,inset 0 -3px 9px #a0caff19,0 23px 65px #02061780;border:1px solid #d5edff33;border-radius:29px;backdrop-filter:blur(24px) saturate(138%)}
dialog::backdrop{background:#01071938;backdrop-filter:blur(2px)}
dialog.settings{width:min(540px,94%)}.tuning input{accent-color:#80d2ff}
.budgets>div{background:linear-gradient(125deg,#2c8aba20,#446eca12)}
.candidate.picked{background:linear-gradient(120deg,#2692e533,#4197ff16)}
.candidate .measure{color:#c6def2}
@media(max-width:1110px){.disks .disk{padding:18px}.dial{width:72px;height:72px}.volumeRight{flex-basis:72px}.capacity{font-size:12px}}
@media(max-width:890px){.button-wrap .move{min-width:101px}#library.compactSizes .grid{grid-template-columns:minmax(0,1fr) 114px 112px}}
@media(max-width:700px){.disks{gap:12px}.disks .disk{padding:16px 21px}.free{margin-top:9px}.dial{width:69px;height:69px}#library.compactSizes .grid{grid-template-columns:1fr auto auto}.row .where{white-space:nowrap}#library .tag{padding:0 4px}}
@media(prefers-reduced-motion:reduce){.button-wrap .glassbtn:active:not(:disabled){transform:none}}
</style></head>
<body>
<canvas id="bg"></canvas><canvas id="optics"></canvas><canvas id="lite" hidden></canvas><div id="dark"></div>
<div id="scroll" tabindex="0" role="region" aria-label="Библиотека игр"><main>
<header>
<div id="grab" class="pywebview-drag-region"><div class="brand"><div class="logo"><svg width="26" height="26" viewBox="0 0 28 28" fill="none" stroke="#fff" stroke-linecap="round" stroke-linejoin="round" stroke-width="2.8"><path d="M4.5 9.5h18l-5-5M23.5 18.5h-18l5 5"/></svg></div><span>Game<b>Shift</b></span><span class="demo" id="demo" hidden>Демо</span></div></div>
<div class="ops"><button class="glassbtn" hidden id="demoWall" type="button" title="Открыть картинку только в браузере" aria-label="Выбрать фон"><svg aria-hidden="true" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="4"/><circle cx="9" cy="10" r="2"/><path d="m5 18 5-4 3 2 4-5 4 5"/></svg><span class="hideMobile">Выбрать фон</span></button><button class="glassbtn" id="refresh" title="Обновить список" aria-label="Обновить"></button><button class="glassbtn square" title="Настройки" aria-label="Настройки" id="settings"></button></div>
<div class="frame-tools" role="group" aria-label="Управление окном">
<button type="button" id="winMin" title="Свернуть" aria-label="Свернуть"><svg viewBox="0 0 20 20"><path d="M4 10.5h12"/></svg></button>
<button type="button" id="winMax" title="Развернуть" aria-label="Развернуть">
<svg viewBox="0 0 20 20" id="maxMark"><rect x="4" y="4" height="12" width="12" rx="2.2"/></svg>
<svg viewBox="0 0 20 20" id="restoreMark"><path d="M7.5 4V3.5Q7.5 2.5 9 2.5h7Q17.5 2.5 17.5 4v7q0 1.5-1.5 1.5h-.5"/><rect x="2.5" y="7.5" width="10" height="10" rx="1.7"/></svg>
</button>
<button type="button" id="winClose" title="Закрыть" aria-label="Закрыть окно"><svg viewBox="0 0 20 20"><path d="m4.5 4.5 11 11m0-11-11 11"/></svg></button>
</div></header>
<div class="driveGroup"><section class="disks" id="drives"></section><svg id="traffic" aria-hidden="true" style="display:none"></svg></div>
<div id="progress" class="panel" role="status" hidden></div>
<div id="notice" role="alert" hidden></div>
<div class="spread bar"><div class="flex"><h1>Мои игры</h1><span class="num" id="count">0</span></div>
<div class="group"><div class="modes" id="filters"></div><label class="search"><span id="lens"></span><input id="q" type="search" aria-label="Поиск по названию" placeholder="Найти игру…" autocomplete="off"></label></div></div>
<section class="panel lens" id="library"></section>
<footer><span id="legend" class="withIcon"></span><button class="bare" id="add"></button></footer>
</main></div>
<dialog id="dlg" aria-labelledby="title"><div class="spread"><h2 id="title"></h2><button class="bare" id="x" aria-label="Закрыть"></button></div>
<div id="details"></div><p id="issue" class="warning" role="alert" hidden></p><div id="buttons" class="actions"></div></dialog>
<div id="toast" hidden role="status"></div>
<script>
'use strict';
const $=id=>document.getElementById(id);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const glyphs={
 gear:'<path d="M5 8 4 5l2-2 3 1 1-3h4l1 3 3-1 2 2-1 3 3 2v4l-3 2 1 3-2 2-3-1-1 3h-4l-1-3-3 1-2-2 1-3-3-2v-4z"/><circle cx="12" cy="12" r="3.5"/>',
 sync:'<path d="M3 11a9 9 0 0 1 15-6l3 3m0-6v6h-6m6 5a9 9 0 0 1-15 6l-3-3m0 6v-6h6"/>',

 search:'<circle cx="10.5" cy="10.5" r="6.8"/><path d="m16 16 5 5"/>',
 close:'<path d="M6 6l12 12M6 18 18 6"/>',
 reset:'<path d="M3 5v6h6M3.3 10a9 9 0 1 1 2.4 8"/>',
 link:'<path d="M9.6 14.4a4.8 4.8 0 0 0 6.8 0l3.4-3.4A4.8 4.8 0 0 0 13 4.2l-1.6 1.6m3 3.8a4.8 4.8 0 0 0-6.8 0L4.2 13a4.8 4.8 0 0 0 6.8 6.8l1.6-1.6"/>',
 safe:'<path d="m12 2 8 3v6c0 5-4 9-8 11-4-2-8-6-8-11V5z"/><path d="m8.6 11.6 2.4 2.6 4.8-5.3"/>',
 ssd:'<rect x="2" y="6" width="20" height="12" rx="2"/><rect x="5" y="9" width="5" height="6" rx=".7"/><path d="M13 10h2m-2 4h2m4-8v12"/>',
 hdd:'<rect x="4" y="2" width="16" height="20" rx="3"/><circle cx="12" cy="10" r="4.7"/><path d="m12 10 5 6M8 18h3"/>',
 up:'<path d="M12 20V4m-7 7 7-7 7 7"/>',down:'<path d="M12 4v16m7-7-7 7-7-7"/>',
 right:'<path d="M4 12h16m-7-7 7 7-7 7"/>',folder:'<path d="M3 19V5a1 1 0 0 1 1-1h5l2 3h9a1 1 0 0 1 1 1v11H3Z"/>',
 plus:'<path d="M4 12h16M12 4v16"/>',check:'<path d="m4 12 5 5L20 6"/>',
 eye:'<path d="M2 12Q12-4 22 12 12 28 2 12Z"/><circle cx="12" cy="12" r="3"/>'
};
function icon(k,n=16){return '<svg aria-hidden="true" width="'+n+'" height="'+n+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round">'+glyphs[k]+'</svg>'}
function fallbackArt(g){
 let a=g.art;
 if(a==null)a=[/hogwarts/i,/call[. ]of[. ]duty/i,/cyberpunk/i,/red[. ]dead/i,/forza/i].findIndex(x=>x.test(g.name));
 if(a===-1){
 const n=Array.from(g.name).reduce((t,k)=>(t*31+k.charCodeAt(0))%360,107);
 const initial=esc(g.name.replace(/[^a-zа-яё0-9]/gi,'').slice(0,2).toUpperCase()||'GS');
 return '<div class="cover" style="background:radial-gradient(ellipse at 75% -20%,hsla('+n+',90%,77%,.98),transparent 73%),linear-gradient(145deg,hsl('+((n+46)%360)+',52%,41%),#172442);display:grid;place-items:center;font-size:19px;font-weight:650;letter-spacing:1px">'+initial+'</div>'
 }
 if(a==null)return '<div class="cover" style="display:grid;place-items:center;color:#abc0fa"><div>'+icon(g.link?'link':'folder',25)+'</div></div>';
 const [sky,haze,mountain,dark,sun,x,y]=[
 ['#121d46','#fbac79','#405587','#121931','#ffefc0',111,29],
 ['#2c3f4a','#f7a763','#5c554e','#24272b','#fbde9b',48,33],
 ['#e7aa3c','#f84779','#733676','#251938','#fff56d',104,40],
 ['#1e1937','#e83d29','#aa2421','#250f1d','#ffd060',74,42],
 ['#3233a9','#df78aa','#59539f','#1e1e4a','#ffe8d6',114,33]
 ][a];
 const id='sky'+(++fallbackArt.counter);
 const tree='<path d="M0 0 -3 8 -1 8 -5 16 -2 16 -7 24 7 24 2 16 5 16 1 8 3 8Z"/>';
 let draw='<path fill="'+mountain+'" d="M0 54 16 29 31 45 45 38 62 57 77 41 96 53 130 31 142 47 160 32V96H0Z"/>';
 if(a===0){
 draw+='<path d="M0 77 34 68 39 61 46 58V31L43 31 50 12 57 31H54V45H61V24H59L65 3 72 24H70V41H75V33H73L80 20 86 33H84V49H89V44H87L94 31 101 44H99V61L111 71 160 85V96H0Z"/>';
 for(let i=0;i<8;i++)draw+='<rect fill="#ffc28e" x="'+(48+i*6)+'" y="'+(48+i%3*3)+'" width="1.7" height="4"/>';
 draw+='<path fill="#f3bd82" d="M64 29h2v7h-2zM49 35h2v5h-2zM79 36h2v6h-2z"/>';
 }else if(a===1){
 draw+='<path d="M0 70Q51 54 86 61T160 53V96H0ZM71 65l3-25 4-2v-6h5v6l4 2 3 24ZM90 64l3-18 3-2v-6h5v6l5 2 3 19Z"/><path transform="translate(95,4) rotate(-13)" d="M-30 20h21L-5 16h12l7 4h6l2 3-6 2H-4l-3-2h-18l-3 3h-2l1-5-3-4h3zm17-6h32v1h-32zM0 13h2v5H0Z"/>';
 }else if(a===2){
 draw='';
 for(let i=0;i<21;i++){let h=12+((i*37)%57);draw+='<path d="M'+i*8+' 96v-'+h+'h10v'+h+'Z"/><rect x="'+(i*8+2)+'" y="'+(100-h)+'" width="2.3" height="'+h*.5+'" fill="'+(i%2?'#fa6b90':'#6be4ec')+'"/>'}
 draw+='<path fill="#271c46" d="M0 79h84L49 96H0ZM160 79H106l20 17h34Z"/><path d="M20 6h5v49h-5zM116 13h4v37h-4z"/>';
 }else if(a===3){
 draw+='<path d="M0 72 16 70 21 55 27 52 28 38 48 38 50 53 55 56 60 68 82 73 100 65 108 49 116 49 119 57 142 64 160 56V96H0Z"/><path d="M84 67v-9l-3-4h-4l-3 11-2 10h19l-1-11-3-6h-3M73 55h17l-5-2-2-5h-5l-1 5Z"/>';
 }else{
 draw+='<path d="M0 67 160 53V96H0Z"/><path fill="#dfcefe" d="M0 88 160 65 160 67 0 94ZM66 70 160 58 160 59Z"/><path fill="#ed6f57" d="M38 68 43 54 67 49 87 36 117 36 129 49 145 54 148 66Z"/><path d="M75 48 90 38H114L122 48ZM48 56h18l-2 5H46Z"/><circle cx="65" cy="67" r="10"/><circle cx="127" cy="64" r="10"/>';
 }
 if(a===0||a===1)for(let i=0;i<38;i++)draw+='<g transform="translate('+(i*53%166)+','+(56+(i*29%20)-Math.abs(80-(i*53%166))*.19)+') scale('+(1+i%3*.35)+')">'+tree+'</g>';
 return '<div class="cover"><svg preserveAspectRatio="xMidYMid slice" viewBox="0 0 160 96" aria-hidden="true"><defs><linearGradient id="'+id+'" x2="0" y2="1"><stop stop-color="'+sky+'"/><stop offset=".67" stop-color="'+haze+'"/></linearGradient></defs><rect width="160" height="96" fill="url(#'+id+')"/><circle cx="'+x+'" cy="'+y+'" r="'+(a===3?32:a===0?13:19)+'" fill="'+sun+'"/><g fill="'+dark+'">'+draw+'</g></svg></div>'
}

fallbackArt.counter=0;

</script>
<script id="fragment" type="x-shader/x-fragment">
precision highp float;
uniform vec2 res,point,texels;
uniform vec4 box,crop,profile,material;
uniform float rad,scale,inclination;
uniform sampler2D wide,soft;

float luma(vec3 x){return dot(x,vec3(.2126,.7152,.0722));}
// Cross-section from the outer rim (t=0) to the plane (t=1).
// Return height in bevel widths and the derivative dh/dt.
vec2 section(float t,bool lip){
 float u=1.-t, u2=u*u;
 float h=sqrt(sqrt(max(0.,1.-u2*u2)));
 float slope=u2*u/max(.00001,h*h*h);
 if(lip){
  float w=t*t*t*(10.+t*(-15.+6.*t));
  float dw=30.*t*t*u2;
  slope=slope*(1.-2.*w)+(1.-2.*h)*dw;
  h=mix(h,1.-h,w);
 }
 return vec2(h,slope);
}
void main(){
 vec2 pos=vec2(gl_FragCoord.x,res.y-gl_FragCoord.y);
 vec2 p=(pos-box.xy)/scale,halfSize=box.zw/scale;
 float r=rad/scale;
 vec2 q=abs(p)-halfSize+r,corner=max(q,0.);
 float d=r-length(corner)-min(0.,max(q.x,q.y));
 float k=material.w;
 bool frame=k<.5,lip=k>4.5;
 float width=min(profile.x,min(halfSize.x,halfSize.y));
 if(d<-.7/scale||(frame&&d>width+.1))discard;
 vec2 texPerPx=max(.001*vec2(1.),texels*crop.zw/res);
 vec2 inset=min(.5*res,max(vec2(.5),.501/texPerPx));
 vec2 at=pos;
 float t=clamp(d/width,0.,1.);
 float spec=0.,edge=0.,nearLight=0.;
 if(t<1.){
  // Outward direction of the rounded rectangle. At a corner the normal rotates.
  float axis=smoothstep(-1.,1.,q.x-q.y);
  vec2 normals=mix(vec2(axis,1.-axis),corner,smoothstep(.0,1.3,length(corner)));
  vec2 dir=normalize(normals+vec2(.000001))*sign(p);
  vec2 surface=section(t,lip);
  vec3 n=normalize(vec3(dir*surface.y,1.));
  // At zero tilt this is orthographic Kube refraction. For a raking
  // view, project the incident slope along the local tangent. Subtract
  // the flat pane's optical path so the wallpaper stays registered.
  vec2 slope=lip?vec2(0.):vec2(.47,.883)*inclination;
  slope-=dir*dot(slope,dir);
  // Only the tangent component that projects onto the glass plane
  // reaches the rolled edge. Compare it with the flat face at full tilt.
  vec2 incidentSlope=slope*(n.z*n.z);
  vec3 incoming=normalize(vec3(incidentSlope,-1.));
  vec3 ray=refract(incoming,n,1./1.5);
  vec3 flatRay=refract(normalize(vec3(slope,-1.)),vec3(0.,0.,1.),1./1.5);
  float thickness=profile.y+width*surface.x;
  vec2 offset=thickness*(ray.xy/max(.001,-ray.z)-incidentSlope)
       -(profile.y+(lip?0.:width))*(flatRay.xy/(-flatRay.z)-slope);
  float limit=min(halfSize.x,halfSize.y)*.87;
  offset*=material.y;
  offset*=min(1.,limit/max(.001,length(offset)));
  vec2 lo=box.xy-box.zw+.5, hi=box.xy+box.zw-.5;
  at=clamp(at+offset*scale,lo,hi);
  vec2 delta=(point-pos)/scale;
  nearLight=exp(-dot(delta,delta)/(k>=3.?9200.:57000.));
  vec2 source=normalize(vec2(-.52,-.89)+.62*nearLight*delta/max(1.,length(delta)));
  float facing=dot(dir,source);
  float shine=pow(max(0.,facing),4.)+.69*pow(max(0.,-facing),5.);
  float tilt=length(n.xy);
  float rim=exp(-max(0.,d)/1.08);
  float shoulder=pow(max(0.,1.-abs(n.z-.56)),6.);
  edge=tilt*tilt;
  spec=profile.w*(.14+.86*shine+.22*nearLight)*
      (.68*rim+.235*edge+.12*shoulder)*(1.+material.z*.26*nearLight);
 }
 // Limit bilinear sampling to the window. Soft taps have a wider footprint.
 at=clamp(at,inset,res-inset);
 vec2 uv=crop.xy+crop.zw*at/res;
 vec2 room=min(at,res-at)*texPerPx;
 float safe=smoothstep(30.,46.,min(room.x,room.y));
 vec3 raw=texture2D(wide,uv).rgb;
 vec3 glass=mix(raw,texture2D(soft,uv).rgb,profile.z*safe*(1.-.84*edge));
 float lum=luma(glass);
 glass=mix(vec3(lum),glass,1.+(frame?0.:.21)+.36*edge);
 glass=mix(glass,vec3(.012,.039,.102),material.x*(1.-.43*edge));
 if(!frame)glass*=1.-.42*smoothstep(.35,.91,lum);
 // A separate specular field leaves the middle clear even on a dark wallpaper.
 glass+=vec3(.86,.95,1.)*spec+vec3(.15,.43,.70)*(.07+.07*nearLight)*edge;
 float alpha=smoothstep(-.55,1.15,d*scale);
 if(frame)alpha*=1.-smoothstep(.82,1.,t);
 gl_FragColor=vec4(clamp(glass,0.,1.)*alpha,alpha);
}
</script>
<script>
// The default wallpaper is procedural. No network resources or window captures.
function aurora(){
 const w=1760,h=1100,a=document.createElement('canvas');a.width=960;a.height=600;
 const ctx=a.getContext('2d');ctx.scale(a.width/w,a.height/h);
 function bloom(x,y,r,colors){
  const g=ctx.createRadialGradient(x,y,0,x,y,r);colors.forEach((v,i)=>g.addColorStop(i/(colors.length-1),v));
  ctx.fillStyle=g;ctx.fillRect(0,0,w,h)
 }
 ctx.fillStyle='#102045';ctx.fillRect(0,0,w,h);
 bloom(1100,40,1200,['#f2a4ac','#9773d4','#345fb5','#05203a']);
 bloom(260,30,850,['#0f2951','#2265bf','#438cec00']);
 bloom(1740,810,840,['#145d93','#141f5c99','#06234000']);
 for(let i=0;i<4;i++){
  const p=[['#c4f7ff','#1763bf','#0b285a'],['#cffbff','#1161bd','#14235d'],['#bcb4ff','#594cd6','#061842'],['#86f4ff','#05759e','#102249']][i];
  const y=[370,635,530,950][i];
  ctx.save();
  if(i==2){ctx.translate(w,0);ctx.scale(-1,1)}
  ctx.beginPath();ctx.moveTo(-50,y+25);
  ctx.bezierCurveTo(790,y+690-100*i,1060,y-625+80*i,w+40,y-130);
  ctx.lineTo(w+40,h+10);ctx.lineTo(-50,h+10);ctx.closePath();
  const g=ctx.createLinearGradient(0,y-250,230,y+420);
  p.forEach((v,n)=>g.addColorStop(n/2,v));ctx.fillStyle=g;
  ctx.shadowColor=p[0];ctx.shadowBlur=i==0?36:20;ctx.fill();ctx.shadowBlur=0;ctx.clip();
  bloom(1300,y-245,670,[p[0],p[1]+'d9',p[2]+'00']);
  bloom(95,y+295,640,[p[0],p[1]+'bc',p[2]+'00']);
  for(let n=0;n<38;n++){
   ctx.beginPath();ctx.moveTo(-60,y+22+n*5);
   ctx.bezierCurveTo(790,y+690-100*i+n*2,1060,y-625+80*i+n*3,w+40,y-130+n*.4);
   ctx.lineWidth=1+n*.04;ctx.strokeStyle='rgba(190,234,255,'+(.11*Math.exp(-n/15))+')';ctx.stroke()
  }
  ctx.restore()
 }
 return a
}
const NATIVE=document.documentElement.dataset.shell==='native';
function frameIcon(on){
 const max=$('winMax');
 if(!max)return;
 document.documentElement.classList.toggle('zoomed',!!on);
 max.title=on?'Восстановить':'Развернуть';max.setAttribute('aria-label',max.title)
}
const demoPan={x:0,y:0,limit:128};
function screenFallback(){
 const dpr=window.devicePixelRatio||1;
 const width=innerWidth,height=innerHeight;
 if(!NATIVE&&location.protocol==='file:'){
  const pad=demoPan.limit;
  return {x:pad+demoPan.x,y:pad+demoPan.y,w:width,h:height,
    monitors:[[0,0,width+pad*2,height+pad*2]],mode:'fill',color:'#101b37'}
 }
 const w=screen.width||width,h=screen.height||height;
 const border=NATIVE?0:Math.max(0,(outerWidth-width)*.5);
 const caption=NATIVE?0:Math.max(0,outerHeight-height-border);
 const x=window.screenX||0,y=window.screenY||0;
 const l=Number.isFinite(screen.left)?screen.left:Math.floor((x+width/2)/w)*w;
 const t=Number.isFinite(screen.top)?screen.top:Math.floor((y+height/2)/h)*h;
 return {x:Math.round((x+border)*dpr),y:Math.round((y+caption)*dpr),
  w:Math.round(width*dpr),h:Math.round(height*dpr),
  monitors:[[Math.round(l*dpr),Math.round(t*dpr),Math.round(w*dpr),Math.round(h*dpr)]],mode:'fill',color:'#101b37'}
}
function desktopBounds(rects){
 const l=Math.min(...rects.map(r=>r[0])),t=Math.min(...rects.map(r=>r[1]));
 return [l,t,Math.max(...rects.map(r=>r[0]+r[2]))-l,Math.max(...rects.map(r=>r[1]+r[3]))-t]
}
function fitWall(w,h,r,mode){
 const [x,y,a,b]=r;
 if(mode==='stretch')return r.slice();
 const k=mode==='center'?1:mode==='fit'?Math.min(a/w,b/h):Math.max(a/w,b/h);
 const dw=Math.round(w*k),dh=Math.round(h*k);
 return [x+Math.round((a-dw)/2),y+Math.round((b-dh)/2),dw,dh]
}
function viewportUV(g,bounds,fx=1,fy=1){
 const [left,top,width,height]=bounds;
 return [(g.x-left)/width,(g.y-top)/height,g.w*fx/width,g.h*fy/height]
}
function composite(picture,g,mode,limit){
 const b=desktopBounds(g.monitors),[left,top,width,height]=b;
 const f=Math.min(1,limit/width,limit/height,Math.sqrt(10500000/(width*height)));
 const surface=document.createElement('canvas');
 surface.width=Math.max(1,Math.round(width*f));surface.height=Math.max(1,Math.round(height*f));
 const cx=surface.getContext('2d',{alpha:false});
 cx.scale(surface.width/width,surface.height/height);cx.translate(-left,-top);
 cx.fillStyle=g.color;cx.fillRect(...b);
 if(mode==='tile'){
  cx.fillStyle=cx.createPattern(picture,'repeat');cx.fillRect(...b)
 }else{
  for(const r of mode==='span'?[b]:g.monitors){
   cx.save();cx.beginPath();cx.rect(...r);cx.clip();
   cx.drawImage(picture,...fitWall(picture.width,picture.height,r,mode));cx.restore()
  }
 }
 return {surface,b}
}

const light=(()=>{
 const bg=$('bg'),canvas=$('optics'),ctx=bg.getContext('2d');
 let picture=null,defaultArt=null,gl=null,program,U={},ratio=1,pointer=[-500,-500],scheduled=0,tex=[],wallVersion=0;
 let liteCtx=null;
 function fallback(){
  gl=null;canvas.hidden=true;
  const css=document.documentElement.classList;
  css.remove('optical');
  if(liteCtx)return;
  const lite=$('lite');
  liteCtx=lite.getContext('2d');
  if(liteCtx){lite.hidden=false;css.add('lite')}
 }
 function init(){
  try{
   gl=canvas.getContext('webgl',{alpha:true,premultipliedAlpha:true,antialias:false,depth:false,stencil:false,preserveDrawingBuffer:false});
   if(!gl)return fallback();
   program=gl.createProgram();
   function compile(type,src){
    const sh=gl.createShader(type);gl.shaderSource(sh,src);gl.compileShader(sh);
    if(!gl.getShaderParameter(sh,gl.COMPILE_STATUS))throw Error(gl.getShaderInfoLog(sh));
    gl.attachShader(program,sh)
   }
   compile(gl.VERTEX_SHADER,'attribute vec2 a; void main(){gl_Position=vec4(a,0.,1.);}');
   compile(gl.FRAGMENT_SHADER,$('fragment').textContent);gl.linkProgram(program);
   if(!gl.getProgramParameter(program,gl.LINK_STATUS))throw Error('WebGL');
   gl.useProgram(program);
   const v=gl.getAttribLocation(program,'a');
   gl.bindBuffer(gl.ARRAY_BUFFER,gl.createBuffer());
   gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,1,-1,-1,1,1,1]),gl.STATIC_DRAW);
   gl.enableVertexAttribArray(v);gl.vertexAttribPointer(v,2,gl.FLOAT,false,0,0);
   for(const name of ['res','point','box','inclination','texels','crop','rad','scale','wide','soft','profile','material'])U[name]=gl.getUniformLocation(program,name);
   tex=[gl.createTexture(),gl.createTexture()];gl.uniform1i(U.wide,0);gl.uniform1i(U.soft,1);
   gl.enable(gl.BLEND);gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
   canvas.hidden=false;document.documentElement.classList.add('optical')
  }catch(e){fallback()}
 }
 let latest=screenFallback(),nativeOK=false,board=null,displayKey='',needsView=true,stream=null;
 let uv=[0,0,1,1];
 function mapTextures(){
  if(!gl)return;
  try{
   const a=board.surface,soft=document.createElement('canvas');
   soft.width=Math.ceil(a.width/3);soft.height=Math.ceil(a.height/3);
   const s=soft.getContext('2d');s.filter='blur(2.4px)';
   s.drawImage(a,0,0,soft.width,soft.height);s.filter='none';
   s.globalCompositeOperation='destination-over';s.drawImage(a,0,0,soft.width,soft.height);

   for(let i=0;i<2;i++){
    gl.activeTexture(gl.TEXTURE0+i);gl.bindTexture(gl.TEXTURE_2D,tex[i]);
    gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,i?soft:a);
    for(const mode of [gl.TEXTURE_MAG_FILTER,gl.TEXTURE_MIN_FILTER])gl.texParameteri(gl.TEXTURE_2D,mode,gl.LINEAR);
    for(const mode of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])gl.texParameteri(gl.TEXTURE_2D,mode,gl.CLAMP_TO_EDGE)
   }
   if(gl.getError()!==gl.NO_ERROR)throw Error('Texture');
  }catch(e){fallback()}
 }
 function updateView(){
  if(checkMode)calibration();
  if(!picture)return;
  const w=bg.clientWidth||innerWidth,h=bg.clientHeight||innerHeight;
  if(w<2||h<2||!innerWidth||!innerHeight)return;
  const g=latest,mode=picture===defaultArt?'fill':g.mode;
  const signature=JSON.stringify([g.monitors,mode,g.color]);
  if(!board||signature!==displayKey){
   displayKey=signature;
   board=composite(picture,g,mode,gl?Math.min(gl.getParameter(gl.MAX_TEXTURE_SIZE),8192):8192);
   mapTextures()
  }
  ratio=Math.min(1.75,devicePixelRatio||1,3200/Math.max(w,h));
  const W=Math.round(w*ratio),H=Math.round(h*ratio);
  if(bg.width!==W||bg.height!==H){bg.width=W;bg.height=H}
  uv=viewportUV(g,board.b,w/innerWidth,h/innerHeight);
  // Crop the same screen pixels for the ordinary background and the glass shader.
  const [u,v,du,dv]=uv;
  ctx.fillStyle=g.color;ctx.fillRect(0,0,W,H);
  surfacePixels=null;
  ctx.drawImage(board.surface,-W*u/du,-H*v/dv,W/du,H/dv);
  if(!gl)return;
  if(canvas.width!==W||canvas.height!==H){canvas.width=W;canvas.height=H}
  gl.viewport(0,0,W,H);gl.useProgram(program);
  gl.uniform2f(U.res,W,H);gl.uniform2f(U.texels,board.surface.width,board.surface.height);gl.uniform1f(U.scale,ratio);gl.uniform4fv(U.crop,uv)
 }
 function resize(){
  if(!nativeOK)latest=screenFallback();
  needsView=true;redraw()
 }
 function gotFrame(g){
  if(g.w<=0||g.h<=0||!g.monitors||!g.monitors.length)return;
  latest=g;nativeOK=true;
  frameIcon(g.maximized);needsView=true;redraw()
 }
 function connect(){
  if(!NATIVE||!window.EventSource||stream)return;
  stream=new EventSource('./geometry');
  stream.onmessage=e=>{try{gotFrame(JSON.parse(e.data))}catch(err){nativeOK=false}};
  stream.onerror=()=>{nativeOK=false;resize()}
 }
 let prevFallback='';
 function moved(){
  if(nativeOK||document.hidden)return;
  const key=[window.screenX,window.screenY,innerWidth,innerHeight,devicePixelRatio,screen.width,screen.height].join(',');
  if(prevFallback!==key){prevFallback=key;resize()}
 }
 if(NATIVE||location.protocol!=='file:'){
  setInterval(moved,32);
  addEventListener('pagehide',()=>{if(stream){stream.close();stream=null}});
  addEventListener('pageshow',connect);connect()
 }
 // Distances are CSS pixels. A flat central pane keeps the desktop registration exact.
 // [bevel width, glass thickness, diffusion, specular gain] in CSS units.
 const profiles=[[17,10,0,.82],[33,21,.44,1.02],[23,13,.89,.66],
              [13,8,.43,.76],[13,7,.33,1.04],[9,4,.32,.82]];
 let forms=profiles,inclination=0;
 const scroll=$('scroll');
 let shade=.42,strength=1,pressed=0,pressure=0,hover=null;
 let target=pointer,previous=0;
 function aim(x,y){
  target=[x,y];
  if(pointer[0]===-500)pointer=target
 }
 function surfaces(){
  const items=[];
  for(const el of document.querySelectorAll('main .lens,main .search,main .modes,main #progress,main .glassbtn')){
   const r=el.getBoundingClientRect();
   if(r.bottom<0||r.top>innerHeight||r.right<0||!r.height||!r.width)continue;
   const kind=el.classList.contains('glassbtn')?4:el.id==='library'?2:el.classList.contains('panel')?1:3;
   const radius=kind>=3?r.height*.5:(parseFloat(getComputedStyle(el).borderTopLeftRadius)||29);
   items.push([r.left,r.top,r.width,r.height,radius,kind])
  }
  // The selected capsule has its own raised lip and shallow concave centre.
  const bar=$('filters');
  if(bar.querySelector('.selected')){
   const cs=getComputedStyle(bar,'::before'),r=bar.getBoundingClientRect();
   const w=parseFloat(cs.width),h=parseFloat(cs.height);
   if(w>0&&h>0&&r.bottom>0&&r.top<innerHeight){
    let shift=parseFloat(bar.style.getPropertyValue('--pillX'))||4,stretch=1;
    if(window.DOMMatrixReadOnly&&cs.transform!=='none'){
     const mat=new DOMMatrixReadOnly(cs.transform);shift=mat.m41;stretch=mat.a
    }
    items.push([r.left+1+shift+w*(1-stretch)*.5,r.top+5,w*stretch,h,h/2,5])
   }
  }
  // Draw the window first so it never covers the interior lenses.
  const radius=document.documentElement.classList.contains('zoomed')?0:12;
  items.unshift([0,0,innerWidth,innerHeight,radius,0]);
  return items
 }
 function gpu(items){
  gl.disable(gl.SCISSOR_TEST);gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT);
  gl.enable(gl.SCISSOR_TEST);gl.uniform2f(U.point,pointer[0]*ratio,pointer[1]*ratio);gl.uniform1f(U.inclination,inclination);
  // Only process a perimeter band for the window. Its centre uses the original background.
  const W=canvas.width,H=canvas.height;
  function region(x,y,w,h){
   if(w<=0||h<=0)return;
   gl.scissor(x,y,w,h);gl.drawArrays(gl.TRIANGLE_STRIP,0,4)
  }
  for(const [x,y,w,h,r,k] of items){
   const f=forms[k];
   gl.uniform4f(U.box,(x+w*.5)*ratio,(y+h*.5)*ratio,w*ratio*.5,h*ratio*.5);
   gl.uniform1f(U.rad,Math.min(r,h*.5,w*.5)*ratio);
   gl.uniform4fv(U.profile,f);
   gl.uniform4f(U.material,shade,strength,pressure,k);
   if(k!==0){
    region(Math.floor(x*ratio),Math.floor(H-(y+h)*ratio),Math.ceil(w*ratio)+1,Math.ceil(h*ratio)+1)
   }else{
    const b=Math.min(Math.ceil((f[0]+2)*ratio),Math.floor(W/2),Math.floor(H/2));
    region(0,0,W,b);region(0,H-b,W,b);
    region(0,b,b,H-b*2);region(W-b,b,b,H-b*2)
   }
  }
  gl.disable(gl.SCISSOR_TEST)
 }
 // Same virtual cross section as the shader. Cache one radius instead of
 // tracing identical rays on every frame in the CPU fallback.
 const radialMaps=new Map();
 function traceSection(t,width,depth,lip){
  t=Math.min(1,Math.max(0,t));
  const u=1-t;
  let h=Math.sqrt(Math.sqrt(1-u**4)),slope=u**3/Math.max(.00001,h**3);
  if(lip){
   const w=t**3*(10+t*(-15+6*t)),dw=30*t*t*u*u;
   slope=slope*(1-2*w)+(1-2*h)*dw;h+=(1-2*h)*w
  }
  const theta=Math.atan(slope),through=Math.asin(Math.sin(theta)/1.5);
  return [(depth+h*width)*Math.tan(theta-through),Math.sin(theta)**2,Math.cos(theta),Math.sin(theta),depth+h*width]
 }
 function radialMap(k,width){
  const key=k+'@'+width+'@'+forms[k][1];
  if(radialMaps.has(key))return radialMaps.get(key);
  if(radialMaps.size>28)radialMaps.clear();
  const map=new Float32Array(257*5);
  for(let i=0;i<=256;i++)map.set(traceSection(i/256,width,forms[k][1],k===5),5*i);
  radialMaps.set(key,map);return map
 }
 let surfacePixels=null,fallbackPixels=null;
 function software(items){
  const c=liteCtx;if(!c||!board)return;
  const W=bg.width,H=bg.height;
  if(c.canvas.width!==W||c.canvas.height!==H){c.canvas.width=W;c.canvas.height=H;fallbackPixels=null}
  if(!surfacePixels)surfacePixels=ctx.getImageData(0,0,W,H).data;
  if(!fallbackPixels)fallbackPixels=c.createImageData(W,H);
  const target=fallbackPixels.data,src=surfacePixels;
  target.fill(0);
  for(const [x,y,w,h,r,k] of items){
   const f=forms[k],rx=w/2,ry=h/2,rad=Math.min(r,rx,ry),band=Math.min(f[0],rx,ry);
   if(band<1)continue;
   const lookup=radialMap(k,band),cx=x+rx,cy=y+ry;
   const l=Math.max(0,Math.floor(x*ratio)),a=Math.max(0,Math.floor(y*ratio));
   const b=Math.min(W,Math.ceil((x+w)*ratio)),end=Math.min(H,Math.ceil((y+h)*ratio));
   const maxShift=.87*Math.min(rx,ry);
   for(let j=a;j<end;j++){
    const py=(j+.5)/ratio-cy,vy=Math.abs(py)-ry+rad;
    const skip=vy<rad-band,mid=Math.floor((x+w-band)*ratio);
    for(let i=l;i<b;i++){
     if(skip&&i>=Math.ceil((x+band)*ratio)&&i<mid){i=mid-1;continue}
     const px=(i+.5)/ratio-cx,vx=Math.abs(px)-rx+rad;
     const dx=Math.max(0,vx),dy=Math.max(0,vy),dist=Math.sqrt(dx*dx+dy*dy);
     const d=rad-dist-Math.min(0,Math.max(vx,vy));
     if(d<-.5/ratio||d>=band)continue;
     const nx=Math.sign(px)*(dist?dx/dist:Number(vx>vy));
     const ny=Math.sign(py)*(dist?dy/dist:Number(vx<=vy));
     const t=Math.max(0,d/band),slot=5*Math.round(256*t);
     let ox=-nx*lookup[slot],oy=-ny*lookup[slot];
     if(inclination&&k!==5){
      const tilt=(.883*nx-.47*ny)*inclination;
      const nz=lookup[slot+2],incident=tilt*nz*nz;
      const z2=(2/3)/Math.sqrt(1+incident*incident),flat=(2/3)/Math.sqrt(1+tilt*tilt);
      const c=z2*nz,eta=c-Math.sqrt(5/9+c*c);
      const down=z2-eta*nz,thick=lookup[slot+4];
      const normal=thick*eta*lookup[slot+3]/down;
      const tangent=incident*thick*(z2/down-1)-tilt*(band+f[1])*(flat/Math.sqrt(5/9+flat*flat)-1);
      ox=nx*normal-ny*tangent;oy=ny*normal+nx*tangent
     }
     const reach=Math.min(strength,maxShift/Math.max(.001,Math.sqrt(ox*ox+oy*oy)))*ratio;
     const sx=Math.max(l,Math.min(b-1,W-1.001,i+ox*reach)),sy=Math.max(a,Math.min(end-1,H-1.001,j+oy*reach));
     const ix=sx|0,iy=sy|0,fx=sx-ix,fy=sy-iy;
     const p=4*(iy*W+ix),q=p+4*W,out=4*(j*W+i);
     const edge=lookup[slot+1],facing=-.505*nx-.863*ny;
     const spec=f[3]*(.14+.86*Math.max(0,facing)**4+.59*Math.max(0,-facing)**5)*
      (.61*Math.exp(-Math.max(0,d)/1.08)+.20*edge+.095*(1-Math.abs(lookup[slot+2]-.56))**6);
     const shadeAt=shade*(1-.43*edge);
     const mix=Math.min(1,Math.max(0,.5+d*ratio))*Math.min(1,(1-t)*5);
     for(let ch=0;ch<3;ch++){
      const top=src[p+ch]+(src[p+ch+4]-src[p+ch])*fx;
      const bottom=src[q+ch]+(src[q+ch+4]-src[q+ch])*fx;
      target[out+ch]=(top+(bottom-top)*fy)*(1-shadeAt)+(ch===0?3:ch===1?10:26)*shadeAt+spec*(ch===0?219:ch===1?242:255)
     }
     target[out+3]=255*mix
    }
   }
  }
  c.putImageData(fallbackPixels,0,0)
 }
 function paint(now){
  scheduled=0;if(document.hidden)return;
  if(needsView){needsView=false;updateView()}
  if(!board)return;
  const dt=Math.max(.001,Math.min(.05,(now-previous)/1000));
  previous=now;
  const rate=1-Math.exp(-dt*15);
  if(pointer!==target){
   pointer=pointer.map((n,i)=>n+(target[i]-n)*rate);
   if(Math.hypot(target[0]-pointer[0],target[1]-pointer[1])<.45)pointer=target
  }
  pressure+=(pressed-pressure)*rate;
  if(Math.abs(pressure-pressed)<.012)pressure=pressed;
  const items=surfaces();
  if(gl)gpu(items);else software(items);
  if((gl&&(pointer!==target||pressure!==pressed))||now<until)redraw()
 }
 let until=0;
 function follow(ms=450){if(!reduced){until=performance.now()+ms;redraw()}}
 document.addEventListener('transitionrun',e=>{
  if(e.propertyName==='transform'&&e.target.matches('.glassbtn,.modes'))follow(520)
 });
 function redraw(){if(!scheduled)scheduled=requestAnimationFrame(paint)}
 const reduced=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
 function reset(){
  pointer=target=[-500,-500];pressed=0;
  if(hover){hover.style.removeProperty('--mx');hover.style.removeProperty('--my');hover=null}
  redraw()
 }
 window.addEventListener('pointermove',e=>{
  if(reduced||$('dlg').open)return;
  aim(e.clientX,e.clientY);
  const panel=e.target.closest('.panel');
  if(hover&&panel!==hover){hover.style.removeProperty('--mx');hover.style.removeProperty('--my')}
  hover=panel;
  if(panel){
   const b=panel.getBoundingClientRect();panel.style.setProperty('--mx',e.clientX-b.x+'px');panel.style.setProperty('--my',e.clientY-b.y+'px')
  }
  if(gl)redraw()
 },{passive:true});
 document.documentElement.addEventListener('pointerleave',reset);
 window.addEventListener('blur',reset);
 document.addEventListener('pointerdown',e=>{
  if(!gl||reduced||$('dlg').open||!e.target.closest('button,.search,.disk'))return;
  aim(e.clientX,e.clientY);pressed=1;redraw()
 },{passive:true});
 for(const type of ['pointerup','pointercancel'])window.addEventListener(type,()=>{if(pressed){pressed=0;redraw()}});
 scroll.addEventListener('scroll',redraw,{passive:true});
 window.addEventListener('resize',resize);
 document.addEventListener('visibilitychange',resize);
 if(window.ResizeObserver)new ResizeObserver(resize).observe(document.querySelector('main'));
 canvas.addEventListener('webglcontextlost',()=>{fallback();resize()});
 function adjust(level,amount,depth=100,glint=100,angle=48){
  inclination=Math.tan(Math.max(0,Math.min(55,angle))*Math.PI/180);
  const thickness=Math.max(.2,Math.min(1.8,depth/100)),brightness=Math.max(0,Math.min(1.6,glint/100));
  forms=profiles.map(([w,h,d,s])=>[w,h*thickness,d,s*brightness]);
  document.documentElement.style.setProperty('--glint',brightness);
  shade=level/100;strength=Number.isFinite(amount)?Math.min(1.6,Math.max(0,amount/100)):1;
  document.documentElement.style.setProperty('--shade',shade);redraw()
 }
 function useDefault(){
  if(!defaultArt)defaultArt=aurora();
  if(picture!==defaultArt)board=null;picture=defaultArt;resize()
 }
 let demoArt=null;
 // Demo-only calibration wallpaper. The source lines are drawn perfectly straight.
 let checkMode=false,checkKey='';
 function calibration(){
  const pad=demoPan.limit,w=innerWidth+2*pad,h=innerHeight+2*pad;
  const first=$('drives').querySelector('.disk');
  const cy=first?first.getBoundingClientRect().top+scroll.scrollTop+first.offsetHeight*.57:180;
  const key=[w,h,cy].join();
  if(picture&&checkKey===key)return;
  checkKey=key;
  const a=document.createElement('canvas');a.width=w;a.height=h;
  const c=a.getContext('2d');
  const g=c.createLinearGradient(0,0,0,h);
  g.addColorStop(0,'#13224f');g.addColorStop(.26,'#5184b0');g.addColorStop(.58,'#172a51');g.addColorStop(1,'#050f29');
  c.fillStyle=g;c.fillRect(0,0,w,h);
  for(let n=0;n<920;n++){
   c.fillStyle='rgba(225,244,255,'+(.15+.65*Math.sin(n)**2)+')';
   c.fillRect((n*311.67)%w,((n*33.16)**1.37)%h,1.3,1.3)
  }
  for(let x=pad+innerWidth*.45;x<w;x+=255){c.fillStyle='#92dcff96';c.fillRect(x,0,4,h)}
  for(let y=pad+cy;y<h;y+=184){
   c.fillStyle='#09203b';c.fillRect(0,y-13,w,26);
   c.fillStyle='#fff0c7';c.fillRect(0,y-13,w,4);
   c.fillStyle='#79deff';c.fillRect(0,y+14,w,2)
  }
  picture=a;board=null
 }
 function testLines(on){
  checkMode=on;checkKey='';demoPan.x=demoPan.y=0;
  if($('demoLines'))$('demoLines').setAttribute('aria-pressed',String(on));
  if(on){calibration();resize()}
  else if(demoArt){picture=demoArt;board=null;resize()}
  else useDefault()
 }

 function clearDemo(){demoArt=null;checkMode=false;checkKey='';
  if($('demoLines'))$('demoLines').setAttribute('aria-pressed','false');
  wallVersion++;demoPan.x=demoPan.y=0}
 // In the offline demo the user can move the viewport without moving the browser.
 if(!NATIVE&&location.protocol==='file:'){
  const grab=$('grab'),limit=demoPan.limit;
  let start=null;
  const bound=x=>Math.max(-limit,Math.min(limit,x));
  grab.title='Потяни, чтобы посмотреть преломление фона. Двойной щелчок вернёт фон в центр.';
  grab.classList.add('pan');
  grab.addEventListener('pointerdown',e=>{
   if(e.button!==0||start)return;
   grab.setPointerCapture(e.pointerId);
   start=[e.pointerId,e.clientX-demoPan.x,e.clientY-demoPan.y]
  });
  grab.addEventListener('pointermove',e=>{
   if(!start||start[0]!==e.pointerId)return;
   demoPan.x=bound(e.clientX-start[1]);demoPan.y=bound(e.clientY-start[2]);resize()
  });
  grab.addEventListener('lostpointercapture',()=>{start=null});
  grab.addEventListener('dblclick',()=>{demoPan.x=demoPan.y=0;resize()})
 }
 async function demoImage(file){
  if(LIVE||file.size>36*1024*1024||!['image/png','image/jpeg','image/webp','image/bmp'].includes(file.type))throw Error('Image');
  const v=++wallVersion,img=new Image(),url=URL.createObjectURL(file);
  try{
   await new Promise((ok,fail)=>{img.onload=ok;img.onerror=fail;img.src=url});
   if(v!==wallVersion)return;
   demoArt=img;testLines(false)
  }finally{URL.revokeObjectURL(url)}
 }
 function load(cfg){
  adjust(cfg.shade,cfg.bend,cfg.depth,cfg.glint,cfg.angle);const v=++wallVersion;
  if(!LIVE&&checkMode){resize();return}
  if(!LIVE&&demoArt){picture=demoArt;resize();return}
  if(!LIVE||!cfg.wall){useDefault();return}
  const img=new Image();
  img.onload=()=>{if(v===wallVersion){picture=img;board=null;resize()}};
  img.onerror=()=>{if(v===wallVersion)useDefault()};
  img.src='./wall?v='+v
 }
 init();
 return {load,adjust,redraw,follow,demoImage,testLines,clearDemo,renderer:()=>gl?'WebGL':'Canvas 2D',hasWall:()=>picture!==defaultArt}
})();

const LIVE=location.protocol==='http:'&&location.hostname==='127.0.0.1'&&location.pathname.startsWith('/glass/');
const GB=1024**3, slash=String.fromCharCode(92), digits=new Intl.NumberFormat('ru-RU',{maximumFractionDigits:2});
const fmt=b=>b==null?'—':b===0?'0 Б':b<1048576?digits.format(b/1024)+' КБ':b<GB?digits.format(b/1048576)+' МБ':digits.format(b/GB)+' ГБ';
const clock=s=>s==null?'':s<60?Math.round(s)+' с':Math.floor(s/60)+' мин '+Math.round(s%60)+' с';
let filter='*',data={games:[],drives:[]},poll=0,sim=0,pending=false,seq=0,revision=0,lastTask=null,toastID,closing=null;
const cfg=()=>data.cfg;
const role=d=>(data.drives.find(x=>x.id===d)||{}).role||'Диск';
const label=d=>role(d)==='Диск'?d:role(d);
const active=()=>lastTask&&!lastTask.done;
const withIcon=(key,str)=>icon(key,17)+'<span>'+esc(str)+'</span>';
const action=(name,attr,cl='')=>'<button class="glassbtn '+cl+'" '+attr+'>'+esc(name)+'</button>';
const pair=(title,value,control='')=>'<div class="pair"><div><small>'+esc(title)+'</small>'+esc(value)+'</div>'+control+'</div>';
const card=g=>'<div class="game">'+art(g)+'<strong>'+esc(g.name)+'</strong></div>';
const setError=msg=>{$('issue').textContent=msg;$('issue').hidden=!msg};
const notice=msg=>{$('notice').textContent=msg;$('notice').hidden=!msg};
function toast(s){clearTimeout(toastID);$('toast').hidden=false;$('toast').textContent=s;toastID=setTimeout(()=>$('toast').hidden=true,3900)}
function complain(e){let s=e.message||String(e);if($('dlg').open)setError(s);else notice(s)}
async function call(route,body={}){
 if(!LIVE)throw Error('Это демо. Для работы с файлами запусти Python-приложение.');
 let response;
 try{response=await fetch('./'+route,{method:'POST',headers:{'X-GameShift':'local-v2','Content-Type':'application/json'},cache:'no-store',credentials:'omit',body:JSON.stringify(body)})}
 catch(e){throw Error('Нет связи с GameShift. Проверь окно Python. Если шёл перенос, проверь состояние папок перед повтором.')}
 if(!response.ok)throw Error('Сеанс завершён. Открой программу заново.');
 const result=await response.json();if(result.error)throw Error(result.error);
 return result.data
}
function demoModel(){
 const c='C:'+slash+'Games',d='D:'+slash+'Games',y='D:'+slash+'NY_games',e='E:'+slash+'Games';
 const examples=[
  ['Hogwarts Legacy',92.69,c,d,'Hogwarts Legacy Complete'],
  ['Call of Duty: Modern Warfare',25.12,y,y,'Call.of.Duty.Modern.Warfare.4.Campaign'],
  ['Cyberpunk 2077',30.39,c,c,'Cyberpunk 2077'],
  ['Red Dead Redemption 2',150.22,e,e,'Red Dead Redemption 2'],
  ['Forza Horizon 5',28.42,d,c,'Forza Horizon 5']
 ];
 const games=examples.map(([name,size,orig,real,f],art)=>({
  name,art,demoBytes:size*GB,home:orig+slash+f,path:real+slash+f,drive:real.slice(0,2),
  link:orig!==real,kind:orig===real?'Папка':'Junction',key:String(art),
  dest:(orig===real?(real===c?d:c):orig)+slash+f,target:orig!==real?orig.slice(0,2):real===c?'D:':'C:'
 }));
 return {cfg:{ssd:c,hdd:d,extra:[y,e],threads:2,full:true,wall:false,shade:32,bend:100},games,
  drives:[{role:'SSD',id:'C:',free:50.77*GB,total:500*GB,root:c},{role:'HDD',id:'D:',free:31.7*GB,total:2000*GB,root:d},{role:'Диск',id:'E:',free:46.5*GB,total:880.58*GB,root:e}],warnings:[]}
}
// Adapt the supplied button-wrap / button / face / button-shadow to dynamic controls.
// The original button keeps its ID, semantics, keyboard focus and click handlers.
function glassButton(button){
 if(button.parentElement?.classList.contains('button-wrap'))return;
 const wrap=document.createElement('span');
 wrap.className='button-wrap'+(button.classList.contains('move')?' move-slot':'');
 wrap.hidden=button.hidden;
 const face=document.createElement('span');face.className='button-face';
 while(button.firstChild)face.appendChild(button.firstChild);
 const shadow=document.createElement('span');
 shadow.className='button-shadow';shadow.setAttribute('aria-hidden','true');
 button.before(wrap);button.appendChild(face);wrap.append(button,shadow)
}
function dressButtons(root){root.querySelectorAll('button.glassbtn').forEach(glassButton)}
function diskCards(){
 const drives=$('drives');
 drives.classList.toggle('trio',data.drives.length===3);
 drives.innerHTML=data.drives.map(d=>{
  const style=d.role==='HDD'?'hdd':d.role==='SSD'?'ssd':'extra';
  const used=Math.max(0,d.total-d.free);
  const fraction=d.total?Math.max(0,Math.min(1,used/d.total)):0;
  const amount=fmt(d.free),split=amount.lastIndexOf(' ');
  const path=esc(d.root);
  const label=esc(d.role+' '+d.id);
  const caption='Занято '+fmt(used)+' из '+fmt(d.total);
  return '<article class="disk panel lens '+style+'" aria-label="'+label+'">'+
   '<div class="volume"><div class="driveName">'+icon(style==='ssd'?'ssd':'hdd',20)+label+'</div>'+
   '<div class="free">'+amount.slice(0,split)+' <span>'+amount.slice(split+1)+'</span></div>'+
   '<div class="capacity">свободно из '+fmt(d.total)+'</div></div>'+
   '<div class="volumeRight"><div class="pathLabel" title="'+path+'">'+path+'</div>'+
   '<div class="dial" title="'+caption+'" aria-label="'+caption+'">'+
   '<svg width="86" height="86" viewBox="0 0 86 86" fill="none" aria-hidden="true"><circle cx="43" cy="43" r="39" stroke="currentColor" opacity=".16"/>'+
   '<circle class="arc" cx="43" cy="43" r="39" transform="rotate(-90 43 43)" stroke="currentColor" stroke-linecap="round" stroke-dasharray="'+(fraction*245.044)+' 246" opacity="'+(fraction?1:0)+'"/></svg>'+
   '<strong>'+Math.round(fraction*100)+'<small>%</small></strong><span>занято</span></div></div></article>'
 }).join('');volumes()
}
function placePill(){
 const bar=$('filters'),pill=bar.querySelector('.selected');
 if(!pill)return;
 const x=pill.offsetLeft,old=parseFloat(bar.style.getPropertyValue('--pillX'));
 if(Number.isFinite(old)&&old!==x){
  bar.style.setProperty('--stretch','1.28');
  clearTimeout(placePill.timer);
  placePill.timer=setTimeout(()=>bar.style.setProperty('--stretch','1'),115)
 }
 bar.style.setProperty('--pillX',pill.offsetLeft+'px');
 bar.style.setProperty('--pillW',pill.offsetWidth+'px')
}
if(window.ResizeObserver)new ResizeObserver(placePill).observe($('filters'));
window.addEventListener('resize',placePill);
function draw(animate=true){
 const query=$('q').value.trim().toLowerCase();
 const keys=['*',...new Set(data.drives.map(d=>d.id))];
 if(!keys.includes(filter))filter='*';
 $('filters').innerHTML=keys.map(d=>'<button data-which="'+esc(d)+'" aria-pressed="'+(filter===d)+'" class="'+(filter===d?'selected':'')+'">'+esc(d==='*'?'Все':label(d))+'</button>').join('');
 placePill();
 const rows=data.games.map((x,i)=>[x,i]).filter(([g])=>(filter==='*'||filter===g.drive)&&[g.name,g.home,g.path].join(' ').toLowerCase().includes(query));
 $('count').textContent=rows.length;
 $('library').classList.toggle('compactSizes',!rows.some(([g])=>g.size!=null));
 const columns='<div class="grid labels"><span>Игра</span><span>Размер</span><span>Где файлы</span><span>Действие</span></div>';
 $('library').innerHTML=columns+rows.map(([g,i])=>{
  const bad=g.error||g.blocked,toSSD=role(g.target)==='SSD';
  const where=g.error?'Проверить':role(g.drive)==='Диск'?g.drive:role(g.drive)+' · '+g.drive;
  const text=bad?'Проверить':'На '+label(g.target);
  const cell=g.size!=null?fmt(g.size):'<span class="unknown" title="Размер появится при выборе переноса">—</span>';
  return '<div class="grid row"><div class="game">'+art(g)+'<button class="gameText" data-info="'+i+'" title="'+esc(g.home)+'"><span class="name">'+esc(g.name)+'</span><span class="path">'+icon(g.link?'link':'folder',14)+'<span>'+esc(g.home)+'</span></span></button></div><span class="size" id="size'+i+'">'+cell+'</span><span class="where"><span class="tag '+(g.error?'fail':role(g.drive)==='HDD'?'hdd':'')+'">'+esc(where)+'</span></span><button class="glassbtn move '+(bad?'':toSSD?'up':'down')+'" data-move="'+i+'" aria-label="'+esc(text+' · '+g.name)+'" '+(active()||pending||data.pending?'disabled':'')+'><span>'+esc(text)+'</span>'+icon(bad?'right':toSSD?'up':'down')+'</button></div>'
 }).join('')+(rows.length?'':'<div class="empty"><strong>'+(data.games.length?'Ничего не найдено':'Здесь появятся твои игры')+'</strong>'+(data.games.length?'Измени запрос или фильтр.':'Добавь папку с играми или укажи диски в настройках.')+'</div>');
 dressButtons($('library'));updateRows(animate);
 light.redraw()
}
function hold(flag){
 pending=flag;
 for(const id of ['refresh','add','settings'])$(id).disabled=!!(active()||flag);
 document.querySelectorAll('[data-move]').forEach(x=>x.disabled=!!(active()||flag||data.pending))
}
// No background inventory. The planner requests an estimate only for an explicitly selected row.
async function measureSelection(game){
 if(game.size!=null)return;
 if(!game.reading){
  game.reason='';
  game.reading=(async()=>{
   try{
    const r=LIVE?await call('size',{key:game.key}):await Promise.resolve({size:game.demoBytes,reserve:reserve(game)});
    game.size=r.size;game.reserve=r.reserve;
    if(data.games.includes(game))draw(false)
   }catch(e){game.reason=e.message}
   finally{game.reading=null}
  })()
 }
 await game.reading
}
function apply(model){
 data=model;
 ++revision;
 diskCards();draw();light.load(model.cfg);
 notice((model.warnings||[]).join('\n'));
 if(model.pending){
  notice('Остался журнал незавершённого переноса. Проверь пути, прежде чем начинать новый.');
  $('notice').insertAdjacentHTML('beforeend',' '+action('Открыть журнал','id="review"'));
  dressButtons($('notice'));$('review').onclick=review
 }

}
async function refresh(){
 if(pending||active())return;
 hold(true);$('refresh').classList.add('working');
 try{
  if(LIVE){
   const current=await call('status');
   if(current.id&&!current.done){showJob(current);watch();return}
   for(const [k,v] of covers)if(!v.src)covers.delete(k);
   const r=await call('scan');apply(r);if(current.id&&current.done&&!$('progress').hidden)showJob(current)
  }else{
   $('progress').hidden=true;lastTask=null;filter='*';$('q').value='';light.clearDemo();apply(demoModel())
  }
 }catch(e){complain(e)}
 finally{hold(false);$('refresh').classList.remove('working')}
}
function dismiss(){
 if(closing)closing();closing=null;seq++;$('dlg').close()
}
function modal(title,html){
 $('dlg').classList.remove('planning');$('dlg').classList.toggle('settings',title==='Настройки');seq++;$('title').textContent=title;$('details').innerHTML=html;dressButtons($('details'));
 $('buttons').textContent='';setError('');
 if(!$('dlg').open)$('dlg').showModal();$('title').tabIndex=-1;$('title').focus({preventScroll:true});$('dlg').scrollTop=0;light.redraw();return seq
}
function btn(name,fn,cl=''){
 const e=document.createElement('button');e.textContent=name;e.className='glassbtn '+cl;
 e.onclick=async()=>{try{await fn()}catch(err){complain(err)}};$('buttons').appendChild(e);glassButton(e);return e
}
function info(g){
 modal('Расположение игры',card(g)+'<div class="box">'+pair('Тип',g.kind)+pair('Путь для ярлыков',g.home)+(g.aliases||[]).map(x=>pair('Ещё одна ссылка',x)).join('')+pair('Где лежат файлы',g.path)+pair('Размер',g.size==null?'При выборе переноса':fmt(g.size))+'</div><p>'+(g.link?'Значок цепочки показывает ссылку на папку игры.':'Игра находится по исходному пути.')+'</p>');
 setError(g.error||g.blocked||g.reason||'');if(!g.error)coverTools(g);
 btn('Закрыть',dismiss);
 if(!g.error&&!g.blocked&&!active()&&!data.pending)btn('На '+label(g.target),()=>prepare(g),'primary')
}
function review(){
 const j=data.pending;
 modal('Проверь незавершённый перенос','<p>'+esc(j.name+' · '+j.date)+'<br>'+esc(j.step)+'</p><div class="box">'+
  [['home','Исходный путь'],['src','Прежние файлы'],['dest','Назначение'],['old','Старая копия'],['link','Временная ссылка'],['stage','Временная копия'],['newlink','Новая временная ссылка']].filter(([k],i,a)=>j[k]&&a.findIndex(([other])=>j[k]===j[other])===i)
  .map(([k,t])=>pair(t+(j.present.includes(k)?' · есть':' · отсутствует'),j[k])).join('')+'</div><p>Проверь папки в Проводнике. Сохрани обе копии, пока не убедишься, что все файлы доступны по исходному пути. Архивация только убирает предупреждение.</p><label class="check"><input type="checkbox" id="checked">Я проверил папки и восстановил рабочий путь.</label>');
 btn('Назад',dismiss);
 const ack=btn('В архив',async()=>{const r=await call('ack',{id:j.id,checked:$('checked').checked});dismiss();$('progress').hidden=true;apply(r)},'primary');
 ack.disabled=true;$('checked').onchange=e=>ack.disabled=!e.target.checked
}
const reserve=g=>g.reserve||GB/4;
const driveFor=id=>data.drives.find(d=>d.id===id);
const driveName=d=>d.role==='Диск'?d.id:d.role+' '+d.id;
const need=(g,d)=>Math.max(0,g.size+reserve(g)-d.free);
const reducedMotion=matchMedia('(prefers-reduced-motion: reduce)').matches;
function routes(g){
 if(g.targets)return g.targets;
 return data.drives.filter(d=>(d.role==='SSD')!==(role(g.drive)==='SSD')).map(d=>{
  const back=g.link&&g.home.slice(0,2)===d.id;
  return {id:d.id,back,dest:back?g.home:d.root+slash+g.home.split(slash).pop()}
 })
}
function estimate(g,i){
 const b=document.querySelector('[data-move="'+i+'"]'),d=driveFor(g.target);
 if(!b||!d||g.error||g.blocked||g.size==null)return;
 const miss=need(g,d);
 b.classList.toggle('tight',!!miss);b.parentElement.classList.toggle('tightSlot',!!miss);
 b.title=miss?'Не хватает '+fmt(miss)+' с запасом. '+(d.role==='SSD'?'Выбрать игры для освобождения места':'Выбрать диск'):'Останется '+fmt(d.free-g.size)+' на '+d.id;
 b.setAttribute('aria-description',b.title);
 const tag=b.querySelector('.shortfall');
 if(tag)tag.remove();
 if(miss)b.insertAdjacentHTML('beforeend','<small class="shortfall">Нужно ещё '+esc(fmt(miss))+'</small>')
}
// Search placements, preferring fewer games and smaller excess. A limited search
// never claims that no plan exists unless the search was exhaustive.
function distribute(items,disks,gap){
 const capacity=new Map(disks.map(d=>[d.id,d.free])),margins=new Map();
 const candidates=items.filter(a=>a.g.size>0&&a.options.some(t=>a.g.size+reserve(a.g)<=capacity.get(t.id))).sort((a,b)=>b.g.size-a.g.size);
 const tail=Array(candidates.length+1).fill(0);
 for(let i=candidates.length-1;i>=0;i--)tail[i]=tail[i+1]+candidates[i].g.size;
 let best=null,visited=0,limited=candidates.length>200;
 const path=[],used=new Set();
 function find(i,sum){
  if(++visited>60000){limited=true;return}
  if(sum>=gap){
   if(!best||path.length<best.list.length||(path.length===best.list.length&&sum<best.sum))best={list:path.slice(),sum};
   return
  }
  if(i>=candidates.length||i>=200||sum+tail[i]<gap||best&&path.length>=best.list.length)return;
  const a=candidates[i];
  for(const t of a.options){
   const f=capacity.get(t.id),key=t.dest.toLowerCase();
   const prev=margins.get(t.id)||0,extra=Math.max(0,reserve(a.g)-prev);
   if(f<a.g.size+extra||used.has(key))continue;
   margins.set(t.id,prev+extra);capacity.set(t.id,f-a.g.size-extra);used.add(key);path.push([a.g.key,t.id]);
   find(i+1,sum+a.g.size);
   margins.set(t.id,prev);capacity.set(t.id,f);used.delete(key);path.pop();
   if(visited>60000)break
  }
  find(i+1,sum)
 }
 if(disks.reduce((n,d)=>n+d.free,0)<gap)return {best:null,limited:false};
 find(0,0);return {best,limited}
}
function selector(opts,id,name){
 return '<select aria-label="'+esc(name)+'">'+opts.map(t=>'<option value="'+esc(t.id)+'" '+(t.id===id?'selected':'')+'>'+esc(driveName(driveFor(t.id)))+'</option>').join('')+'</select>'
}
const confirmation=()=>LIVE?'<label class="check"><input type="checkbox" id="agree"><span>Игры и лаунчеры закрыты. После проверки каждой копии удалить прежние файлы без корзины.</span></label>':'<p class="good">Демо · Файлы на компьютере не изменятся.</p>';
function startButton(p,steps){
 const go=btn(LIVE?(steps.length>1?'Начать очередь':'Перенести'):'Начать демо',async()=>{
  if(active()||pending)return;
  go.disabled=true;hold(true);
  try{
   if(LIVE){
    const j=await call('start',{ticket:p.ticket,agreed:$('agree').checked});
    dismiss();showJob(j);watch()
   }else{dismiss();simulate(steps)}
   $('progress').scrollIntoView({block:'nearest',behavior:reducedMotion?'auto':'smooth'})
  }finally{hold(false)}
 },'primary');
 if(LIVE){go.disabled=true;$('agree').onchange=e=>go.disabled=!e.target.checked}
}
async function prepare(g,target=g.target){
 if(active()||pending)return;
 if(g.error||g.blocked)return info(g);
 const opts=routes(g),route=opts.find(t=>t.id===target),disk=driveFor(target);
 if(!route||!disk)return info(g);
 const back=route.back;
 const id=modal((back?'Вернуть на ':'Перенести на ')+driveName(disk)+'?',card(g)+'<p>Считаем размер этой игры и проверяем место…</p>');
 btn('Отмена',dismiss);
 try{
  const p=LIVE?await call('prepare',{key:g.key,target}):{size:g.demoBytes,dest:route.dest,source:g.path,free:disk.free,reserve:reserve(g)};
  if(id!==seq)return;
  g.size=p.size;g.reserve=p.reserve;disk.free=p.free;
  if(p.spaces)for(const d of data.drives)if(d.id in p.spaces)d.free=p.spaces[d.id];
  diskCards();draw();
  const left=p.free-p.size,ok=left>=p.reserve;
  if(!ok&&disk.role==='SSD')return await planner(g,p);
  const alt=opts.filter(t=>!need(g,driveFor(t.id)));
  $('details').innerHTML=card(g)+(opts.length>1?'<div class="pair"><span>Целевой диск</span>'+selector(opts,target,'Целевой диск')+'</div>':'')+
   '<div class="box">'+pair('Сейчас · '+fmt(g.size),p.source)+pair('После переноса',p.dest)+pair('Свободное место · '+target,ok?fmt(p.free)+' → '+fmt(left):'Не хватает '+fmt(p.reserve-left)+' с учётом запаса')+'</div>'+
   (ok?'<p>'+ (back?'Исходная папка займёт место ссылки.':g.link?'Ссылка по исходному пути будет вести прямо в новую папку.':'По прежнему пути останется точка соединения.')+'</p><p class="small">Robocopy · '+cfg().threads+' пот. · '+(cfg().full?'SHA-256':'Быстрая сверка по именам, размеру и времени')+'</p>'+confirmation():
   '<p class="warning">'+(alt.length?'Игра поместится на '+alt.map(t=>esc(t.id)).join(', ')+'. Выбери другой диск.':'Ни на одном доступном диске игра целиком не помещается. Освободи место вручную или добавь библиотеку.')+'</p>');
  const sel=$('details').querySelector('select');if(sel)sel.onchange=()=>prepare(g,sel.value);
  if(ok)startButton(p,[{g,target,dest:p.dest}])
 }catch(e){if(id===seq){$('details').innerHTML=card(g);setError(e.message)}}
}
async function planner(g,p,prior){
 const ssd=driveFor(g.target),disks=data.drives.filter(d=>d.id!==ssd.id);
 const gap=p.size+p.reserve-p.free;
 const id=modal('Освободить место на SSD','');
 $('dlg').classList.add('planning');btn('Отмена',dismiss);
 const candidates=data.games.filter(a=>a.drive===ssd.id&&!a.error&&!a.blocked);
 const list=candidates.map(a=>({g:a,options:routes(a).filter(t=>disks.some(d=>d.id===t.id)).sort((x,y)=>Number(y.back)-Number(x.back))}));
 const available=disks.reduce((n,d)=>n+d.free,0);
 let best=null,limited=false;
 function suggestKnown(){({best,limited}=distribute(list.filter(a=>a.g.size>0),disks,gap))}
 suggestKnown();
 const checked=new Map(prior||[]);
 const selected=list.map(a=>checked.get(a.g.key)||a.options.find(t=>a.g.size&&need(a.g,driveFor(t.id))===0)?.id||a.options[0]?.id);
 $('details').innerHTML='<div class="incoming">'+art(g)+'<div><strong>'+esc(g.name)+'</strong><small>'+fmt(p.size)+' · '+esc(g.drive)+' → '+esc(ssd.id)+'</small></div><div class="gap"><small>Нужно освободить</small><b>'+fmt(gap)+'</b></div></div>'+
  '<div class="budgets" id="budgets"></div><div class="spread planHead"><b>Какие игры перенести с SSD?</b><button class="bare" id="suggest" title="Предложить вариант из игр с известным размером" hidden>Подобрать</button></div>'+
  '<div class="choices">'+list.map(({g:a,options},i)=>{
   return '<div class="candidate"><label><input type="checkbox" data-choice="'+i+'">'+art(a)+'<span><b title="'+esc(a.path)+'">'+esc(a.name)+'</b><small class="measure"></small></span></label>'+selector(options,selected[i],'Диск для '+a.name)+'</div>'
  }).join('')+'</div><div id="advice" aria-live="polite"></div><div class="small">Сейчас на SSD свободно '+fmt(p.free)+'. Запас для установки · '+fmt(p.reserve)+'. Каждая игра переносится целиком.</div>';
 let ready=[];
 let validating=false;
 const go=btn('Проверить план',async()=>{
  if(!ready.length||go.disabled)return;
  const steps=ready.concat([{g,target:ssd.id,dest:p.dest}]);
  go.disabled=true;hold(true);
  validating=true;const frozen=Array.from(checked);
  const inputs=[...$('details').querySelectorAll('input:not(:disabled),select:not(:disabled),button:not(:disabled)')];
  inputs.forEach(b=>b.disabled=true);
  try{
   setError('');
   const result=LIVE?await call('queue',{moves:steps.map(s=>({key:s.g.key,target:s.target}))}):{steps:steps.map(s=>({source:s.g.path,dest:s.dest,size:s.g.size,target:s.target}))};
   if(id!==seq)return;
   modal('Подтвердить очередь','<p>Сначала освободим место, затем перенесём '+esc(g.name)+' на SSD.</p><div class="box">'+result.steps.map((x,i)=>'<div class="step"><b>'+(i+1)+'</b><div><strong>'+esc(steps[i].g.name)+'</strong><small>'+esc(x.source)+' → '+esc(x.dest)+'</small></div><span>'+fmt(x.size)+'</span></div>').join('')+'</div><p class="small">При отмене или ошибке очередь остановится. Уже перенесённые игры останутся на новых дисках.</p>'+confirmation());
   $('dlg').classList.add('planning');
   btn('Назад',()=>planner(g,p,frozen));startButton(result,steps)
  }finally{
   validating=false;hold(false);inputs.forEach(b=>b.disabled=false);go.disabled=false
  }
 },'primary');
 let settings;
 if(LIVE){
  settings=btn('Настроить диски',options);$('buttons').insertBefore(settings.parentElement,go.parentElement)
 }
 const rows=[...$('details').querySelectorAll('.candidate')];
 function update(){
  if(validating)return;
  setError('');
  let freed=0,conflict=false,waiting=false;
  const unknown=list.some(a=>a.g.size==null);
  const impossible=available<gap||(!unknown&&!best&&!limited);
  if(settings)settings.parentElement.hidden=!impossible;
  $('suggest').hidden=!best;
  const left=new Map(disks.map(d=>[d.id,d.free])),paths=new Set(),margins=new Map(),moves=[];
  rows.forEach((row,i)=>{
   const {g:a,options}=list[i],target=selected[i],t=options.find(o=>o.id===target);
   const box=row.querySelector('input'),sel=row.querySelector('select');
   const fit=a.size==null||a.size>0&&options.some(o=>need(a,driveFor(o.id))===0);
   box.disabled=!fit||!options.length||available<gap;
   if(box.disabled)checked.delete(a.key);
   const on=checked.has(a.key);
   row.classList.toggle('picked',on);box.checked=on;
   sel.disabled=box.disabled||options.length<2;
   const desc=row.querySelector('.measure');
   desc.textContent=a.reading?'Считаем…':a.size==null?(a.reason?'Ошибка · отметить для повтора':'Размер при выборе'):fmt(a.size)+(fit?'':a.size?' · Не помещается целиком':' · Пустая папка');
   desc.title=a.reason||'';
   if(!on||!t)return;
   if(a.size==null){waiting=true;return}
   if(paths.has(t.dest.toLowerCase()))conflict=true;
   paths.add(t.dest.toLowerCase());
   const prev=margins.get(target)||0,extra=Math.max(0,reserve(a)-prev);
   margins.set(target,prev+extra);
   freed+=a.size;left.set(target,left.get(target)-a.size-extra);
   moves.push({g:a,target,dest:t.dest})
  });
  const missing=Math.max(0,gap-freed);
  const over=disks.filter(d=>left.get(d.id)<0);
  $('budgets').innerHTML=disks.map(d=>'<div class="'+(left.get(d.id)<0?'over':'')+'"><small>'+esc(driveName(d))+' · '+(left.get(d.id)<0?'не хватает':'доступно с запасом')+'</small><b>'+fmt(Math.abs(left.get(d.id)))+'</b></div>').join('');
  let message='';
  if(impossible){
   const sum=list.reduce((n,a)=>n+(a.g.size||0),0);
   const why=available<gap?'На дисках хранения суммарно свободно '+fmt(available)+'.':sum<gap?'На SSD недостаточно доступных для переноса игр.':'Игры не помещаются целиком на доступных дисках с учётом запаса.';
   message=why+' Освободи место вручную или добавь ещё один диск в настройках.'
  }
  else if(waiting)message='Считаем размер выбранных игр…';
  else if(conflict)message='Две игры попадут в одну папку. Измени целевой диск.';
  else if(over.length){
   const d=over[0];
   let suggestion='';
   for(const a of moves.filter(x=>x.target===d.id)){
    const alt=routes(a.g).find(t=>t.id!==d.id&&left.get(t.id)>=a.g.size+Math.max(0,reserve(a.g)-(margins.get(t.id)||0))&&!paths.has(t.dest.toLowerCase()));
    if(alt){suggestion=' Для «'+a.g.name+'» выбери '+alt.id;break}
   }
   message='На '+d.id+' не хватает '+fmt(-left.get(d.id))+'.'+(suggestion||' Измени выбор или распредели игры по другим дискам.')
  }else if(missing)message='Осталось освободить '+fmt(missing)+'.'+(limited&&!best?' Попробуй распределить игры вручную.':'');
  if(unknown&&!waiting&&missing&&!over.length&&!impossible&&!conflict)message+=' Отметь игру, чтобы узнать её размер.';
  ready=!waiting&&!impossible&&!conflict&&!over.length&&!missing?moves:[];
  $('suggest').disabled=waiting;
  go.disabled=!ready.length;
  $('advice').className=ready.length?'good':'warning';
  $('advice').textContent=ready.length?'Освободится '+fmt(freed)+' · После установки на SSD останется '+fmt(p.free+freed-p.size):message
 }
 rows.forEach((row,i)=>{
  const box=row.querySelector('input'),sel=row.querySelector('select'),a=list[i].g;
  box.onchange=async()=>{
   if(!box.checked){checked.delete(a.key);update();return}
   checked.set(a.key,sel.value);
   if(a.size==null){
    const read=measureSelection(a);
    update();
    await read;
    if(id!==seq)return;
    if(a.size==null)checked.delete(a.key);
    else if(checked.has(a.key)&&need(a,driveFor(selected[i]))){
     const fit=list[i].options.find(t=>!need(a,driveFor(t.id)));
     if(fit){selected[i]=sel.value=fit.id;checked.set(a.key,fit.id)}
    }
    suggestKnown()
   }
   update();
   if(a.reason&&a.size==null)setError(a.name+' · '+a.reason)
  };
  sel.onchange=()=>{selected[i]=sel.value;if(box.checked)checked.set(a.key,sel.value);update()}
 });
 $('suggest').onclick=()=>{
  if(!best)return;checked.clear();
  for(const [key,target] of best.list){
   const i=list.findIndex(a=>a.g.key===key);checked.set(key,target);selected[i]=target;rows[i].querySelector('select').value=target
  }
  update()
 };
 hydrate();update()
}
function simulate(steps){
 const job={id:Date.now(),phase:'Копирование',detail:'Демонстрация · Файлы не изменяются',percent:0,cancel:true,done:false,length:steps.length,completed:[]};
 let i=0,start=performance.now();
 function tick(){
  const {g,target,dest}=steps[i],t=Math.min(1,(performance.now()-start)/2200);
  Object.assign(job,{name:g.name,index:i+1,source:g.drive,target,phase:t<.74?'Копирование':'Проверка',percent:(i+t)/steps.length*100});
  showJob({...job});
  if(t<1)return;
  const src=driveFor(g.drive),dst=driveFor(target);
  src.free+=g.size;dst.free-=g.size;g.path=dest;g.drive=target;g.link=g.home!==dest;
  g.kind=g.link?'Junction':'Папка';
  const next=routes(g).find(t=>t.back)||routes(g)[0];g.target=next.id;g.dest=next.dest;
  job.completed.push({name:g.name,dest});diskCards();draw();
  if(++i<steps.length){start=performance.now();return}
  clearInterval(sim);filter='*';showJob({...job,phase:'Демо завершено',detail:job.completed.map(x=>'✓ '+x.dest).join('\n'),ok:true,done:true})
 }
 tick();sim=setInterval(tick,85)
}
const palette=['#82d5ff','#77e8ce','#c5adff','#ffbf8c','#ff9fc6'];
function accent(id){const index=data.drives.findIndex(d=>d.id===id);return palette[Math.max(0,index)%palette.length]}
const covers=new Map();
function art(g){
 const found=covers.get(g.home);
 if(found?.src)return '<div class="cover"><img alt="" src="'+esc(found.src)+'"></div>';
 const built=fallbackArt(g);
 if(!LIVE||g.error||!g.key)return built;
 return built.replace('class="cover"','class="cover" data-cover="'+esc(g.key)+'"')
}
// A large library should not queue a shell icon lookup for every game at startup.
const coverViewport=window.IntersectionObserver?new IntersectionObserver(entries=>{
 for(const item of entries){
  if(item.isIntersecting&&item.target.isConnected){
   coverViewport.unobserve(item.target);readCover(item.target)
  }
 }
},{rootMargin:'64px 0px'}):null;
function hydrate(){
 if(!LIVE||active())return;
 if(coverViewport)coverViewport.disconnect();
 for(const el of document.querySelectorAll('[data-cover]')){
  if(coverViewport)coverViewport.observe(el);else readCover(el)
 }
}
function readCover(el){
 if(active())return;
  const g=data.games.find(g=>g.key===el.dataset.cover);
  if(!g||covers.has(g.home))return;
  const request={};covers.set(g.home,request);
  const image=new Image();
  image.onload=()=>{
   if(covers.get(g.home)!==request)return;
   const src=image.src;covers.set(g.home,{src});
   document.querySelectorAll('[data-cover]').forEach(node=>{
    if(node.dataset.cover===g.key){node.removeAttribute('style');node.textContent='';node.appendChild(image.cloneNode());delete node.dataset.cover}
   })
  };
  image.src='./art/'+encodeURIComponent(g.key)+'?v='+revision

}
function coverTools(g){
 const el=document.createElement('div');el.className='coverTools';
 $('details').appendChild(el);
 function tool(name,fn){
  const b=document.createElement('button');b.textContent=name;b.className='bare';el.appendChild(b);
  b.onclick=async()=>{b.disabled=true;const id=seq;try{await fn()}catch(err){if(seq===id)setError(err.message)}finally{b.disabled=false}}
 }
 function painted(src){if(src)covers.set(g.home,{src});else covers.delete(g.home);draw();if(el.isConnected)info(g)}
 const picker=document.createElement('input');picker.type='file';picker.accept='image/jpeg,image/png,image/webp';picker.hidden=true;el.appendChild(picker);
 tool('Своя обложка',()=>picker.click());
 picker.onchange=async()=>{
  const f=picker.files[0];if(!f)return;
  try{
   if(f.size>20*1024*1024||!['image/png','image/jpeg','image/webp'].includes(f.type))throw Error('Выбери PNG, JPEG или WebP до 20 МБ.');
   const im=await createImageBitmap(f),cv=document.createElement('canvas');
   cv.width=520;cv.height=312;
   const scale=Math.max(cv.width/im.width,cv.height/im.height);
   cv.getContext('2d').drawImage(im,(520-im.width*scale)/2,(312-im.height*scale)/2,im.width*scale,im.height*scale);im.close();
   const src=cv.toDataURL('image/jpeg',.91);
   if(LIVE)await call('cover',{key:g.key,image:src.split(',')[1]});painted(src)
  }catch(err){setError(err.message)}
 };
 if(LIVE)tool('Из SteamGridDB',async()=>{
  if(!confirm('Отправить название «'+g.name+'» в SteamGridDB и заменить обложку первым совпадением? Нужен ключ STEAMGRIDDB_API_KEY.'))return;
  const r=await call('online',{key:g.key});painted('./art/'+g.key+'?t='+Date.now());toast('Обложка · '+r.title)
 });
 tool('Сбросить обложку',async()=>{if(LIVE)await call('reset-art',{key:g.key});painted(null)});
 hydrate()
}
function chooseDisk(id){
 if(active()||pending)return;
 filter=id;draw();document.querySelectorAll('.disk').forEach(el=>el.setAttribute('aria-pressed',el.dataset.disk===filter?'true':'false'))
}
function controls(){
 const disks=$('drives'),bar=$('filters');
 function select(el){if(el)chooseDisk(el.dataset.disk===filter?'*':el.dataset.disk)}
 disks.onclick=e=>select(e.target.closest('.disk'));
 disks.onkeydown=e=>{if(['Enter',' '].includes(e.key)){e.preventDefault();select(e.target.closest('.disk'))}};
 $('library').addEventListener('contextmenu',e=>{
  const row=e.target.closest('.row');if(!row||pending||active())return;
  e.preventDefault();info(data.games[+row.querySelector('[data-info]').dataset.info])
 });
 let drag=null,skip=false;
 bar.onpointerdown=e=>{
  const b=e.target.closest('[data-which]');if(!b||e.button!==0)return;
  skip=false;drag={start:e.clientX,x:b.offsetLeft,w:b.offsetWidth,index:e.pointerId};
 };
 bar.onpointermove=e=>{
  if(!drag||drag.index!==e.pointerId)return;
  const delta=e.clientX-drag.start;
  if(!skip&&Math.abs(delta)<4)return;
  skip=true;bar.setPointerCapture(e.pointerId);bar.classList.add('dragging');
  bar.style.setProperty('--pillX',Math.max(4,Math.min(bar.clientWidth-drag.w-4,drag.x+delta))+'px');
  bar.style.setProperty('--pillW',drag.w+'px');light.redraw()
 };
 bar.onpointerup=e=>{
  if(!drag)return;
  drag=null;bar.classList.remove('dragging');
  if(!skip)return;
  const distance=b=>{const r=b.getBoundingClientRect();return Math.abs(e.clientX-r.left-r.width/2)};
  const near=[...bar.children].sort((a,b)=>distance(a)-distance(b))[0];chooseDisk(near.dataset.which);placePill()
 };
 bar.onpointercancel=()=>{drag=null;skip=false;bar.classList.remove('dragging');placePill()};
 bar.onclick=e=>{if(skip&&e.detail){skip=false;return}const el=e.target.closest('button');if(el)chooseDisk(el.dataset.which)};
 window.addEventListener('keydown',e=>{if(e.key==='Escape'&&!$('dlg').open&&$('q').value){$('q').value='';draw()}});
 document.addEventListener('pointermove',e=>{
  if(reducedMotion)return;
  const wrap=e.target.closest('.button-wrap');
  if(!wrap)return;
  const r=wrap.getBoundingClientRect();
  wrap.style.setProperty('--pull',Math.round((e.clientX-r.left-r.width/2)*.045)+'px')
 },{passive:true})
}
const oldArc=new Map();
function volumes(){
 const cards=[...$('drives').querySelectorAll('article')];
 cards.forEach((card,i)=>{
  const d=data.drives[i];
  card.dataset.disk=d.id;card.dataset.tone=String(i%palette.length);card.setAttribute('role','button');card.tabIndex=0;
  card.setAttribute('aria-pressed',String(filter===d.id));card.style.setProperty('--c',accent(d.id));
  const path=card.querySelector('.pathLabel');
  card.querySelector('.volume').firstElementChild.after(path);
  const arc=card.querySelector('.arc'),end=arc.getAttribute('stroke-dasharray'),start=oldArc.get(d.id)||'0 246';
  oldArc.set(d.id,end);
  if(!reducedMotion&&start!==end&&arc.animate)arc.animate([{strokeDasharray:start},{strokeDasharray:end}],{duration:780,easing:'cubic-bezier(.15,.83,.3,1)'})
 })
}
function updateRows(animate){
 document.querySelectorAll('.disk').forEach(el=>el.setAttribute('aria-pressed',String(filter===el.dataset.disk)));
 const focus=filter==='*'?'#d8ecff':accent(filter);
 $('filters').style.setProperty('--selected',focus);
 $('library').querySelectorAll('.row').forEach((row,n)=>{
  const b=row.querySelector('[data-move]'),i=+b.dataset.move,g=data.games[i];
  row.style.setProperty('--where',accent(g.drive));b.dataset.tone=String(data.drives.findIndex(d=>d.id===g.target)%palette.length);
  row.querySelector('.gameText').setAttribute('aria-label','Сведения об игре '+g.name);
  estimate(g,i);
  if(animate&&!reducedMotion&&row.animate&&n<14)row.animate([{opacity:.1,transform:'translateY(7px)'},{opacity:1,transform:'none'}],{duration:280,delay:Math.min(100,n*15),fill:'backwards',easing:'cubic-bezier(.19,.85,.31,1)'})
 });
 hydrate()
}
function flowLights(j){
 const a=j.source,b=j.target;
 $('progress').style.setProperty('--c',accent(b));
 document.querySelectorAll('.disk').forEach(d=>d.classList.toggle('running',!j.done&&[a,b].includes(d.dataset.disk)));
 const path=$('traffic');
 if(j.done||!a||!b){path.style.display='none';return}
 const cards=[...$('drives').querySelectorAll('.disk')];
 const from=cards.find(d=>d.dataset.disk===a),to=cards.find(d=>d.dataset.disk===b);
 if(!from||!to){path.style.display='none';return}
 const root=$('drives').getBoundingClientRect(),r=from.getBoundingClientRect(),t=to.getBoundingClientRect();
 const x=r.left-root.left+r.width*.5,y=r.bottom-root.top,u=t.left-root.left+t.width*.5,v=t.bottom-root.top;
 const key=[x,y,u,v].join();
 if(path.dataset.key!==key){
  path.dataset.key=key;
  path.style.setProperty('--from',accent(a));path.style.setProperty('--to',accent(b));
  const line=Math.abs(y-v)<3?'M'+x+' '+(y-3)+' Q'+x+' '+(y+10)+' '+(x+(u-x)*.12)+' '+(y+10)+' H'+(u-(u-x)*.12)+' Q'+u+' '+(v+10)+' '+u+' '+(v-3):'M'+x+' '+y+' C'+x+' '+(y+20)+' '+u+' '+(v-t.height-20)+' '+u+' '+(v-t.height);
  path.innerHTML='<defs><linearGradient id="tint"><stop stop-color="'+accent(a)+'"/><stop offset="1" stop-color="'+accent(b)+'"/></linearGradient></defs><path d="'+line+'" stroke="url(#tint)" opacity=".55"/><path class="stream" d="'+line+'" stroke="white" pathLength="100"/>'
 }
 path.style.display=''
}
function showJob(j){
 const first=j.id!==lastTask?.id||j.done!==lastTask?.done;
 if(LIVE&&j.spaces&&data.drives.some(d=>d.id in j.spaces&&d.free!==j.spaces[d.id])){
  for(const d of data.drives)if(d.id in j.spaces)d.free=j.spaces[d.id];
  for(const item of j.completed||[]){
   const step=data.games.find(g=>g.home===item.home&&g.targets?.some(t=>t.dest===item.dest));
   if(!step||step.path===item.dest)continue;
   const dest=step.targets.find(t=>t.dest===item.dest);
   const source=step.drive;step.path=item.dest;step.drive=dest.id;step.target=source;step.link=step.home!==item.dest;step.kind=step.link?'Junction':'Папка';
  }
  diskCards();draw(false)
 }
 lastTask=j;
 const bar=$('progress');bar.hidden=false;
 if(first||!$('stage')){
  bar.innerHTML='<div class="spread"><div class="progress-title"><strong id="stage"></strong><div id="phase" class="small"></div></div><button class="glassbtn" id="cancel"></button></div><div id="rail" class="track"><div class="used" id="fill"></div></div><div id="meta" class="small"></div>';
  glassButton($('cancel'));
  $('cancel').onclick=async()=>{
   try{
    if(lastTask.done){bar.hidden=true;light.redraw();return}
    if(!LIVE){clearInterval(sim);showJob({...lastTask,done:true,phase:'Демо отменено',detail:'Уже перенесено игр · '+lastTask.completed.length});return}
    $('cancel').disabled=true;await call('cancel',{id:lastTask.id})
   }catch(e){complain(e)}
  };
  hold(false);draw()
 }
 $('stage').textContent=(j.length>1?'Шаг '+j.index+' из '+j.length+' · ':'')+j.name;flowLights(j);
 $('phase').textContent=j.phase+(j.done?'':' · '+Math.floor(j.percent)+' %');
 $('phase').className='small'+(j.done?(j.ok?' good':' warning'):'');
 $('cancel').querySelector('.button-face').textContent=j.done?'Готово':'Отменить';$('cancel').disabled=!j.done&&!j.cancel;
 $('rail').hidden=!!j.done;
 $('rail').className='track'+(j.percent<4?' busy':'');
 $('fill').style.width=(j.percent<4?100:j.percent)+'%';
 $('meta').textContent=[j.detail,j.ok&&j.avg!=null?'Копирование '+clock(j.copySecs)+' ('+digits.format(j.avg)+' МБ/с) · проверка '+clock(j.verifySecs)+' · всего '+clock(j.totalSecs):'',j.rate>0&&!j.done?'≈ '+digits.format(j.rate)+' МБ/с':'',j.seconds&&!j.done?'до конца этапа ≈ '+clock(j.seconds):''].filter(Boolean).join(' · ');
 light.redraw()
}
function watch(){
 clearTimeout(poll);
 const check=async()=>{
  try{
   const j=await call('status');
   if(!j.id)throw Error('Операция не найдена.');
   showJob(j);
   if(j.done){if(j.ok&&j.length>1){filter='*';$('q').value=''}apply(await call('scan'));return}
   poll=setTimeout(check,550)
  }catch(e){complain(e);poll=setTimeout(check,3500)}
 };
 poll=setTimeout(check,450)
}
function options(){
 if(!cfg())return;
 const c=JSON.parse(JSON.stringify(cfg()));
 for(const k of ['bend','depth','glint'])if(!Number.isFinite(c[k]))c[k]=100;
 if(!Number.isFinite(c.angle))c.angle=48;
 const slider=(id,label,min,max)=>'<div class="tuning"><input type="range" id="'+id+'" min="'+min+'" max="'+max+'" aria-label="'+label+'" value="'+c[id]+'"><output id="out-'+id+'" for="'+id+'">'+c[id]+(id==='angle'?'°':'%')+'</output></div>';
 const build=()=>{
  const edit=k=>action('Выбрать','data-pick="'+k+'" '+(LIVE?'':'disabled'));
  const check=(id,title,val,off=false)=>'<label class="check"><input type="checkbox" id="'+id+'" '+(val?'checked ':'')+(off?'disabled':'')+'><span>'+esc(title)+'</span></label>';
  modal('Настройки','<div class="box">'+(LIVE?check('wall','Использовать обои Windows',c.wall):'')
     +pair('Liquid Glass · '+light.renderer(),'Преломление',slider('bend','Преломление',0,160))
     +pair('Профиль линзы','Толщина стекла',slider('depth','Толщина стекла',20,180))
     +pair('0° · прямо','Наклон луча',slider('angle','Наклон луча',0,55))
     +pair('Освещение','Блики',slider('glint','Блики',0,160))
     +pair('Оформление','Затемнение',slider('shade','Затемнение',15,80))+'</div>'+
    '<p>Укажи папки игр на SSD и HDD. Для второго HDD добавь папку с другой буквой диска. Папки одного тома используют общее свободное место.</p>'+
    '<div class="box">'+pair('SSD · активные игры',c.ssd,edit('ssd'))+pair('HDD · хранение',c.hdd,edit('hdd'))+
    c.extra.map((x,i)=>pair('Дополнительная библиотека',x,'<button class="bare" aria-label="Убрать из списка" data-drop="'+i+'">'+icon('close',18)+'</button>')).join('')+
    '<div class="pair">'+action('Добавить папку','data-pick="extra" '+(LIVE?'':'disabled'))+'</div></div>'+
    '<div class="box">'+pair('Robocopy','Потоки копирования','<select id="threads" aria-label="Потоки копирования">'+[1,2,4,8,16].map(x=>'<option '+(x===c.threads?'selected':'')+'>'+x+'</option>').join('')+'</select>')+
    check('full','Сверять содержимое файлов по SHA-256',c.full)+'<p class="small">Полная проверка перечитывает обе копии. Быстрая сверяет структуру, размеры и время изменения и может пропустить повреждение данных.</p></div>'+
    (!LIVE?'<p>Это демо. Настройки сохраняются до сброса.</p>':'<p class="small">Если обои недоступны, используется встроенный фон. Очистка списка библиотек не удаляет файлы.</p>'));
  closing=()=>light.adjust(cfg().shade,cfg().bend,cfg().depth,cfg().glint,cfg().angle);
  for(const id of ['shade','bend','depth','glint','angle'])$(id).oninput=e=>{
   c[id]=Number(e.target.value);
   $('out-'+id).textContent=c[id]+(id==='angle'?'°':'%');
   light.adjust(c.shade,c.bend,c.depth,c.glint,c.angle)
  };
  if(LIVE)$('wall').onchange=e=>c.wall=e.target.checked;
  $('full').onchange=e=>c.full=e.target.checked;
  $('threads').onchange=e=>c.threads=Number(e.target.value);
  document.querySelectorAll('[data-pick]').forEach(b=>b.onclick=async()=>{
   const before=seq;b.disabled=true;
   try{const p=await call('pick');if(before!==seq||!p.path)return;
     if(b.dataset.pick==='extra'){if(!c.extra.includes(p.path))c.extra.push(p.path)}else c[b.dataset.pick]=p.path;
     build()
   }catch(e){complain(e)}finally{b.disabled=false}
  });
  document.querySelectorAll('[data-drop]').forEach(b=>b.onclick=()=>{c.extra.splice(Number(b.dataset.drop),1);build()});
  if(LIVE){
   const test=document.createElement('div');
   test.className='box';
   test.innerHTML=pair('Проверка на временных файлах','2 МБ в профиле · без доступа к играм',action('Тест переноса','id="test"'))+'<div class="pair"><div class="small" id="testlog">Запусти перед первым переносом.</div></div>';
   $('details').append(test);
   const button=$('test'),log=$('testlog');
   dressButtons(test);$('details').insertBefore(test,$('details').querySelector('.box'));
   button.onclick=async()=>{
    button.disabled=true;log.textContent='Проверяю Robocopy и Junction…';
    try{log.textContent=(await call('selftest',{test:true})).message;log.className='good small'}
    catch(e){log.textContent=e.message;log.className='warning small'}
    finally{button.disabled=false}
   };
   btn('Выйти',async()=>{await call('close');dismiss();document.querySelector('main').textContent='GameShift завершил работу. Вкладку можно закрыть.'},'bare')
  }
  btn('Отмена',dismiss);
  btn('Сохранить',async()=>{
   const x=LIVE?await call('save',c):{...data,cfg:c};dismiss();apply(x);toast('Настройки сохранены')
  },'primary')
 };
 build()
}
if(!LIVE){
 const picker=document.createElement('input');
 picker.type='file';picker.accept='image/png,image/jpeg,image/webp,image/bmp';
 const test=document.createElement('button');test.id='demoLines';test.className='glassbtn';
 test.setAttribute('aria-pressed','false');test.setAttribute('aria-label','Тест стекла');
 test.title='Показать или скрыть фон с прямыми линиями';
 test.innerHTML='<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M3 6h18M3 12c4 0 4 5 9 5s5-5 9-5M4 20h16"/></svg><span class="hideMobile">Тест стекла</span>';
 test.onclick=()=>light.testLines(test.getAttribute('aria-pressed')!=='true');
 $('demoWall').before(test);
 $('demoWall').hidden=false;
 $('demoWall').onclick=()=>picker.click();
 picker.onchange=async()=>{
  const file=picker.files[0];picker.value='';
  if(!file)return;
  try{await light.demoImage(file)}
  catch(e){toast('Выбери изображение JPG, PNG, BMP или WebP до 36 МБ.')}
 };
 $('refresh').title='Сбросить демо';
 $('refresh').setAttribute('aria-label','Сбросить демо')
}
$('demo').hidden=LIVE;$('settings').innerHTML=icon('gear',19);
$('refresh').innerHTML=icon(LIVE?'sync':'reset',17)+'<span class="hideMobile">'+(LIVE?'Обновить':'Сбросить')+'</span>';
dressButtons(document.querySelector('header'));
$('lens').innerHTML=icon('search',17);$('x').innerHTML=icon('close',21);
$('add').innerHTML=withIcon(LIVE?'plus':'gear',LIVE?'Добавить папку':'Настройки демо');
$('legend').innerHTML=withIcon('link',LIVE?'Значок цепочки отмечает ссылку. Нажми на игру, чтобы увидеть оба пути.':'Демо с вымышленными данными. Файлы не изменяются.');
$('q').oninput=draw;$('refresh').onclick=refresh;$('settings').onclick=options;
controls();
$('library').onclick=e=>{
 const b=e.target.closest('button');if(!b)return;
 if(b.dataset.info!=null)info(data.games[b.dataset.info]);
 if(b.dataset.move!=null)prepare(data.games[b.dataset.move])
};
$('add').onclick=async()=>{
 if(!LIVE||!cfg())return options();
 hold(true);
 try{
  const p=await call('pick');
  if(p.path){const c=cfg();apply(await call('save',{...c,extra:[...c.extra,p.path]}))}
 }catch(e){complain(e)}finally{hold(false)}
};
$('x').onclick=dismiss;
$('dlg').oncancel=e=>{e.preventDefault();dismiss()};

function setupFrame(){
 if(!NATIVE)return;
 const header=document.querySelector('header');
 const pin=()=>header.classList.toggle('pinned',$('scroll').scrollTop>3);
 pin();$('scroll').addEventListener('scroll',pin,{passive:true});
 let sending=false;
 async function command(action){
  if(sending)return;
  sending=true;
  try{
   if(action==='close'){
    if(active()||pending){toast('Сначала дождись завершения операции или отмени перенос.');return}
    await call('close');
    return
   }
   const result=await call('window',{action});
   frameIcon(result.maximized)
  }catch(e){toast(e.message)}finally{sending=false}
 }
 $('winMin').onclick=()=>command('minimize');
 $('winMax').onclick=()=>command('toggle');
 $('winClose').onclick=()=>command('close');
 $('grab').ondblclick=e=>{if(e.button===0){e.preventDefault();command('toggle')}};
}
setupFrame();
window.addEventListener('beforeunload',e=>{if(active()&&LIVE){e.preventDefault();e.returnValue=''}});
refresh();

</script>
</body></html>
'''

if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        msg = describe(exc)
        print(msg, file=sys.stderr)
        if WIN and '--self-test' not in sys.argv:
            ctypes.windll.user32.MessageBoxW(None, msg, 'GameShift', 0x10)
        raise SystemExit(1)
