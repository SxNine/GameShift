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
            'threads': 2, 'full': True, 'wall': True, 'shade': 42}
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
    amount=count=0
    while folders:
        here=folders.pop()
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
    return dict(size=amount,count=count)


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
    returning = row['link']
    require(in_roots(src,roots) and in_roots(home,roots), 'Папка вне библиотек.')
    require(not src.name.lower().startswith(PREFIX), 'Служебное имя.')
    if returning:
        dest=home
    else:
        dest=Path(cfg['hdd'] if norm(src.parent)==norm(cfg['ssd']) or
                  (not testing and src.drive.casefold()==Path(cfg['ssd']).drive.casefold())
                  else cfg['ssd']) / src.name
    require(not related(src,dest), 'Пути совпадают или вложены.')
    for x in (dest,src):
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
    if returning:
        check_link(home,src)
    else:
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
        self.status=dict(id=self.ticket,name=row['name'],phase='Подготовка',percent=0,done=False,
                         cancel=True,detail='',rate=0,seconds=None,ok=False,bytes=0)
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
            self.report(totalSecs=round(time.monotonic()-self.started,1),ok=True,phase='Игра возвращена' if self.row['link'] else 'Игра перенесена',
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
        for p in (stage,old,oldlink):
            require(not exists(p), 'Временное имя занято.')
        self.info=dict(id=self.ticket,name=self.row['name'],src=str(src),home=str(home),
                       dest=str(dest),stage=str(stage),old=str(old),link=str(oldlink),
                       back=back,original=list(self.row['ident']),date=time.strftime('%Y-%m-%d %H:%M'))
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
            if back:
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
            if back:
                remove_link(oldlink,src)
                require(key(plain(src))==tree[0]['.'],'Исходный каталог изменился.')
                move_name(src,old)
            else:
                check_link(home,dest)
            self.report(phase='Освобождение места',percent=98,detail='Удаление проверенного оригинала')
            self.save('Очистка старой копии')
            guarded_cleanup(old,tree)
            self.journal.unlink()
        except BaseException as exc:
            if committed:
                raise Problem('Новый путь уже подключён. Проверь остатки старой копии в журнале. '+describe(exc)) from exc
            try:
                if moved_home:
                    if back:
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
                if made_link and exists(oldlink):
                    remove_link(oldlink,dest)
                if public:
                    require(key(plain(dest))==created,'Путь копии изменён.')
                    move_name(dest,stage)
                if created is not None and exists(stage):
                    require(key(plain(src))==tree[0]['.'],'Исходный каталог недоступен. Копия сохранена.')
                    if back:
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


def active(app):
    return app.job and not app.job.snapshot()['done']


def read_pending(state):
    pending=load_json(state/'pending.json',None)
    if pending:
        pending['present']=[f for f in ('src','dest','old','link','stage','home') if exists(pending[f])]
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
            g['drive']=Path(r['path']).drive.upper()
            if not r['error']:
                try:
                    src,home,dest,back=plan(r,cfg,roots)
                    g['dest']=str(dest)
                    g['target']=dest.drive.upper()
                except (OSError,Problem) as ex:
                    g['blocked']=describe(ex)
            public.append(g)
        return dict(games=public,drives=list(drives.values()),cfg=cfg,
                    warnings=list(dict.fromkeys(messages)),pending=read_pending(self.state),
                    status=self.job.snapshot() if self.job else None)

    def request(self,route,body):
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
                    src,home,dest,back=plan(r,self.cfg,plans_for(self.cfg))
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
                    self.plans[ticket]=(r,time.monotonic(),files)
                    result.update(ticket=ticket,free=free,reserve=reserve,dest=str(dest),source=str(src))
            return result
        with LOCK:
            require(not self.closed and not active(self),'Сейчас выполняется перенос.')
            if route=='scan':
                return self.listing()
            if route=='save':
                cfg={k:body[k] for k in DEFAULTS}
                require(cfg['threads'] in (1,2,4,8,16) and type(cfg['threads']) is int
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
                plan(row,self.cfg,plans_for(self.cfg))
                self.plans.clear()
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
            return self.send_data('text/html; charset=utf-8',HTML.encode('utf-8'))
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
            require(0<n<=32768, 'Неверный размер запроса.')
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
                                            background_color='#13213b')
                    app.ui=w
                    def closing(*_):
                        with LOCK:
                            if active(app):
                                return False
                            app.closed=True
                            return True
                    w.events.closing+=closing
                    webview.start(gui='edgechromium',private_mode=True)
                    return
                except (Exception,SystemExit) as exc:
                    app.ui=None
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
        for returning in (False,True):
            rows,_=list_games([a,b])
            require(len(rows)==1 and rows[0]['link']==returning,'Ошибка обнаружения тестовой игры.')
            job=Transfer(rows[0],cfg,tmp,testing=True)
            job.run()
            require(job.status['ok'],job.status['detail'])
            require((game/'files'/'уровень.bin').read_bytes()==data and (game/'empty').is_dir(),
                    'Содержимое контрольной папки не совпадает.')
            require(reparse(os.lstat(game))!=returning,'Ошибка проверки ссылки.')
        require(not list(b.iterdir()), 'Остатки на втором диске.')
    return 'OK · Robocopy, SHA-256, создание Junction и возврат тестовой папки.'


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
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='10' fill='%235580ee'/%3E%3Cpath d='M6 11h20l-5-5M26 21H6l5 5' stroke='white' stroke-linejoin='round' stroke-width='3' fill='none'/%3E%3C/svg%3E">
<title>GameShift</title><style>
@property --shine {syntax:"<angle>";inherits:false;initial-value:-55deg}
*{box-sizing:border-box}
[hidden]{display:none!important}
:root{--ink:#f7fbff;--muted:#c5d6e9;--line:rgba(227,242,255,.16);--blue:#8ad6ff;--mint:#69f3ce;--warn:#ffd293;--shade:.42;--mx:18%;--my:0%}
*{scrollbar-color:#b7d5ff63 #111c3208;scrollbar-width:thin}
::-webkit-scrollbar{width:7px}::-webkit-scrollbar-thumb{background:#b7d5ff75;border-radius:20px}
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
.panel,.search,.modes{position:relative;background:linear-gradient(120deg,#ffffff16,transparent 58%,#b5dfff09),#07112469;backdrop-filter:saturate(130%) blur(19px);-webkit-backdrop-filter:saturate(130%) blur(19px);border:1px solid #e8f4ff4a;border-top-color:#ffffff80;border-bottom-color:#b6dbff55;box-shadow:inset 0 1px 1px #fff3,inset 0 -2px 3px #c7e7ff15,0 12px 32px #000b241c,0 2px 5px #03071e29;border-radius:26px}
.panel:before{content:"";position:absolute;inset:0;border-radius:inherit;pointer-events:none;background:radial-gradient(420px circle at var(--mx) var(--my),#effcff17,transparent 65%)}
.panel:after,.glassbtn:after{content:"";pointer-events:none;position:absolute;inset:-1px;border-radius:inherit;padding:1px;background:conic-gradient(from var(--shine,-55deg),#ffffffbd,transparent 11% 37%,#ffffff95 48%,transparent 60% 83%,#ffffffe0);-webkit-mask:linear-gradient(#fff 0 0) content-box,linear-gradient(#fff 0 0);-webkit-mask-composite:xor;mask-composite:exclude;transition:--shine .42s}
@supports not ((mask-composite:exclude) or (-webkit-mask-composite:xor)){.panel:after,.glassbtn:after{display:none}}
.optical .lens{backdrop-filter:none;-webkit-backdrop-filter:none}
.glassbtn{overflow:hidden;padding:0 17px;height:41px;border-radius:40px;color:#f8fcff;border:1px solid #f2faff5c;border-top-color:#ffffff9a;box-shadow:inset 0 -2px 3px #f7fdff55,inset 0 2px 3px #fcffff16,inset 0 0 1px 2px #e0f5ff1a,0 5px 10px -4px #00082685;background:linear-gradient(155deg,#ffffff2b,#ffffff0a 50%,#d1eaff20),#13214340;backdrop-filter:blur(7px) saturate(130%);text-shadow:0 1px 3px #0f17297a}
.glassbtn:before{content:"";position:absolute;inset:0;background:linear-gradient(115deg,transparent 20%,#fff5 43%,#fff0 55%);transform:translateX(-96%);transition:transform .65s cubic-bezier(.16,.76,.17,1);pointer-events:none}
.glassbtn:hover:before{transform:translateX(96%)}.glassbtn:hover:after{--shine:-122deg}.glassbtn:hover:not(:disabled){transform:scale(.982);box-shadow:inset 0 -2px 4px #fff6,inset 0 2px 4px #fff3,0 3px 7px #0002}
.glassbtn:active:not(:disabled){transform:perspective(220px) rotateX(14deg) scale(.96)}
.square{width:41px;padding:0;flex:none}.bare{color:#d9ecff;padding:7px;border-radius:12px}.bare:hover{background:#fff1}
.disks{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(345px,100%),1fr));gap:18px;margin:27px 0 29px}
.disk{--c:var(--blue);padding:21px 25px 20px;background:linear-gradient(115deg,#558fe64a,#5089ce13 65%,#a2dbff23),#0616323b}
.disk.hdd{--c:var(--mint);background:linear-gradient(120deg,#24beae43,#10636713 65%,#a4edd51c),#04283247}
.diskpic{display:grid;place-items:center;width:47px;height:47px;border-radius:16px;background:linear-gradient(155deg,#ffffff20,#ffffff05);border:1px solid #fff3;box-shadow:inset 0 1px 3px #ffffff24;color:var(--c);margin-right:13px}
.driveName{font-size:18px;font-weight:650;letter-spacing:-.3px}.pathLabel{font-size:13px;margin-top:3px;color:#e0eaf8;max-width:15vw;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.free{font-size:26px;line-height:1.18;font-weight:680;letter-spacing:-.65px;text-align:right}.free small{display:block;font-weight:400;letter-spacing:0;margin-top:4px;color:#e3edf7}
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
.move{height:39px;justify-self:end;min-width:125px}.move.up,.primary{background:linear-gradient(135deg,#4484f399,#5ecbfc40),#436ab843;border-color:#a1dbff99;color:white}
.move.down{background:linear-gradient(155deg,#c1ffef30,#50e6cf0a 55%,#ceffee20),#18445345;color:#dcfff8;border-color:#bbf6ef69}
.danger{background:#93442488}.warning,#notice{color:var(--warn)}.good{color:var(--mint)}.muted{color:var(--muted)}
footer{color:#d1dff2;font-size:13px;padding:18px 4px;flex-wrap:wrap}footer button{font-size:13px}.note{font-size:13px;line-height:1.45;color:#d4e5f7}.withIcon{min-width:0}
#notice{background:#38271bd9;border:1px solid #ffdc9140;margin:13px 0;border-radius:15px;font-size:14px;padding:13px 16px;white-space:pre-line;overflow-wrap:anywhere}
.empty{text-align:center;padding:55px 20px;color:#d9e3f7}.empty strong{display:block;font-size:18px;margin-bottom:8px}
dialog{margin:auto;position:fixed;inset:0;background:linear-gradient(155deg,#ffffff14,#35588717),rgba(13,25,48,.94);border:1px solid #cedfff66;border-radius:26px;box-shadow:inset 0 1px 2px #fff5,0 28px 98px #0308238c;width:min(510px,94%);max-height:91vh;color:white;padding:23px 25px;backdrop-filter:blur(27px) saturate(125%);overflow:auto}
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
</style></head>
<body>
<canvas id="bg"></canvas><canvas id="optics"></canvas><div id="dark"></div>
<main>
<header>
<div class="brand"><div class="logo"><svg width="26" height="26" viewBox="0 0 28 28" fill="none" stroke="#fff" stroke-linecap="round" stroke-linejoin="round" stroke-width="2.8"><path d="M4.5 9.5h18l-5-5M23.5 18.5h-18l5 5"/></svg></div><span>Game<b>Shift</b></span><span class="demo" id="demo" hidden>Демо</span></div>
<div class="ops"><button class="glassbtn" id="refresh" title="Обновить список" aria-label="Обновить"></button><button class="glassbtn square" title="Настройки" aria-label="Настройки" id="settings"></button></div>
</header>
<section class="disks" id="drives"></section>
<div id="progress" class="panel" role="status" hidden></div>
<div id="notice" role="alert" hidden></div>
<div class="spread bar"><div class="flex"><h1>Мои игры</h1><span class="num" id="count">0</span></div>
<div class="group"><div class="modes" id="filters"></div><label class="search"><span id="lens"></span><input id="q" type="search" aria-label="Поиск по названию" placeholder="Найти игру…" autocomplete="off"></label></div></div>
<section class="panel lens" id="library"></section>
<footer><span id="legend" class="withIcon"></span><button class="bare" id="add"></button></footer>
</main>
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
function art(g){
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
 const id='sky'+(++art.counter);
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

art.counter=0;

</script>
<script id="fragment" type="x-shader/x-fragment">
precision highp float;
uniform vec2 res;
uniform vec2 point;
uniform vec4 box;
uniform float rad;
uniform float scale;
uniform sampler2D wide;
uniform sampler2D soft;
void main(){
    vec2 uv=vec2(gl_FragCoord.x,res.y-gl_FragCoord.y)/res;
    vec2 pos=uv*res;
    vec2 v=pos-box.xy;
    vec2 edge=abs(v)-box.zw+rad;
    float depth=rad-length(max(edge,0.0))-min(0.0,max(edge.x,edge.y));
    if(depth<0.0)discard;
    vec2 nn=0.5*(edge+sqrt(edge*edge+vec2(12.0)));
    vec2 normal=normalize(sign(v)*nn+vec2(0.00001));
    float t=clamp(1.0-depth/(27.0*scale),0.,1.);
    float fold=pow(t,5.0);
    float bell=6.75*(1.-t)*t*t;
    vec2 offset=(normal*(bell*28.-fold*14.)+v/box.zw*4.)*scale/res;
    vec2 c=normal*1.35*t*scale/res;
    vec2 p=uv+offset;
    vec3 split=vec3(texture2D(wide,p+c).r,texture2D(wide,p).g,texture2D(wide,p-c).b);
    vec3 base=mix(texture2D(soft,p).rgb,split,0.12+0.72*t*t);
    float glint=dot(normal,normalize(vec2(-.48,-.88)));
    float shine=pow(max(0.,glint),2.)+.54*pow(max(0.,-glint),3.);
    float cursor=exp(-length(point-pos)/(128.*scale));
    base*=1.-.20*bell;
    base+=vec3(.86,.95,1.)*((.10+.35*shine+.28*cursor)*fold+(.025+.14*shine)*t*t+.14*cursor);
    gl_FragColor=vec4(base,smoothstep(0.,1.4*scale,depth));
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
const light=(()=>{
 const bg=$('bg'),canvas=$('optics'),ctx=bg.getContext('2d');
 let picture=null,defaultArt=null,gl=null,program,U={},ratio=1,pointer=[-500,-500],scheduled=0,tex=[],wallVersion=0;
 function fallback(){gl=null;document.documentElement.classList.remove('optical');canvas.hidden=true}
 function init(){
  try{
   gl=canvas.getContext('webgl',{alpha:true,premultipliedAlpha:false,antialias:false,depth:false,stencil:false,preserveDrawingBuffer:true});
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
   for(const name of ['res','point','box','rad','scale','wide','soft'])U[name]=gl.getUniformLocation(program,name);
   tex=[gl.createTexture(),gl.createTexture()];gl.uniform1i(U.wide,0);gl.uniform1i(U.soft,1);
   canvas.hidden=false;document.documentElement.classList.add('optical')
  }catch(e){fallback()}
 }
 function resize(){
  const w=innerWidth,h=innerHeight;if(!picture||w<2||h<2)return;
  ratio=Math.min(1.5,devicePixelRatio||1,2400/Math.max(w,h));
  const W=bg.width=Math.round(w*ratio),H=bg.height=Math.round(h*ratio);
  const z=Math.max(W/picture.width,H/picture.height);
  ctx.drawImage(picture,(W-picture.width*z)/2,(H-picture.height*z)/2,picture.width*z,picture.height*z);
  if(!gl)return;
  try{
   canvas.width=W;canvas.height=H;
   gl.viewport(0,0,W,H);gl.useProgram(program);gl.uniform2f(U.res,W,H);gl.uniform1f(U.scale,ratio);
   const soft=document.createElement('canvas');soft.width=Math.ceil(W/3);soft.height=Math.ceil(H/3);
   const s=soft.getContext('2d');s.filter='blur('+Math.max(3,ratio*5)+'px)';
   s.drawImage(bg,-14,-14,soft.width+28,soft.height+28);
   for(let i=0;i<2;i++){
    gl.activeTexture(gl.TEXTURE0+i);gl.bindTexture(gl.TEXTURE_2D,tex[i]);
    gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,i?soft:bg);
    for(const mode of [gl.TEXTURE_MAG_FILTER,gl.TEXTURE_MIN_FILTER])gl.texParameteri(gl.TEXTURE_2D,mode,gl.LINEAR);
    for(const mode of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])gl.texParameteri(gl.TEXTURE_2D,mode,gl.CLAMP_TO_EDGE)
   }
   if(gl.getError()!==gl.NO_ERROR)throw Error('Texture');
   redraw()
  }catch(e){fallback()}
 }
 function paint(){
  scheduled=0;if(!gl||document.hidden)return;
  gl.disable(gl.SCISSOR_TEST);gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT);
  gl.enable(gl.SCISSOR_TEST);gl.uniform2f(U.point,pointer[0]*ratio,pointer[1]*ratio);
  for(const el of document.querySelectorAll('.lens')){
   const r=el.getBoundingClientRect();
   if(r.bottom<0||r.top>innerHeight||!r.height||!r.width)continue;
   gl.scissor(Math.floor(r.left*ratio),Math.floor(canvas.height-r.bottom*ratio),
       Math.ceil(r.width*ratio)+1,Math.ceil(r.height*ratio)+1);
   gl.uniform4f(U.box,(r.left+r.width*.5)*ratio,(r.top+r.height*.5)*ratio,r.width*ratio*.5,r.height*ratio*.5);
   gl.uniform1f(U.rad,Math.min(26,r.height*.5)*ratio);
   gl.drawArrays(gl.TRIANGLE_STRIP,0,4)
  }
  gl.disable(gl.SCISSOR_TEST)
 }
 function redraw(){if(!scheduled&&gl)scheduled=requestAnimationFrame(paint)}
 const reduced=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
 window.addEventListener('pointermove',e=>{
  if(reduced)return;
  pointer=[e.clientX,e.clientY];
  const panel=e.target.closest('.panel');
  if(panel){
   const b=panel.getBoundingClientRect();panel.style.setProperty('--mx',e.clientX-b.x+'px');panel.style.setProperty('--my',e.clientY-b.y+'px')
  }
  redraw()
 },{passive:true});
 window.addEventListener('scroll',redraw,{passive:true});
 window.addEventListener('resize',resize);
 document.addEventListener('visibilitychange',redraw);
 if(window.ResizeObserver)new ResizeObserver(redraw).observe(document.querySelector('main'));
 canvas.addEventListener('webglcontextlost',fallback);
 function adjust(level){document.documentElement.style.setProperty('--shade',level/100)}
 function useDefault(){
  if(!defaultArt)defaultArt=aurora();
  picture=defaultArt;resize()
 }
 function load(cfg){
  adjust(cfg.shade);const v=++wallVersion;
  if(!LIVE||!cfg.wall){useDefault();return}
  const img=new Image();
  img.onload=()=>{if(v===wallVersion){picture=img;resize()}};
  img.onerror=()=>{if(v===wallVersion)useDefault()};
  img.src='./wall?v='+v
 }
 init();
 return {load,adjust,redraw,hasWall:()=>picture!==defaultArt}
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
 const c='C:'+slash+'Games',d='D:'+slash+'Games',y='D:'+slash+'NY_games';
 const examples=[
  ['Hogwarts Legacy',92.69,c,d,'Hogwarts Legacy Complete'],
  ['Call of Duty: Modern Warfare',72.91,y,y,'Call.of.Duty.Modern.Warfare.4.Campaign'],
  ['Cyberpunk 2077',85.23,c,c,'Cyberpunk 2077'],
  ['Red Dead Redemption 2',119.57,d,d,'Red Dead Redemption 2'],
  ['Forza Horizon 5',132.46,d,c,'Forza Horizon 5']
 ];
 const games=examples.map(([name,size,orig,real,f],art)=>({
  name,art,size:size*GB,home:orig+slash+f,path:real+slash+f,drive:real.slice(0,2),
  link:orig!==real,kind:orig===real?'Папка':'Junction',key:String(art),
  dest:(orig===real?(real===c?d:c):orig)+slash+f,target:real===c?'D:':'C:'
 }));
 return {cfg:{ssd:c,hdd:d,extra:[y],threads:2,full:true,wall:false,shade:32},games,
  drives:[{role:'SSD',id:'C:',free:128.35*GB,total:500*GB,root:c},{role:'HDD',id:'D:',free:847.62*GB,total:2000*GB,root:d}],warnings:[]}
}
function diskCards(){
 $('drives').innerHTML=data.drives.map(d=>{
  const h=d.role==='HDD';
  return '<div class="disk panel lens '+(h?'hdd':'')+'"><div class="spread"><div class="flex"><div class="diskpic">'+icon(h?'hdd':'ssd',27)+'</div><div><div class="driveName">'+esc(d.role+' '+d.id)+'</div><div class="pathLabel" title="'+esc(d.root)+'">'+esc(d.root)+'</div></div></div><div class="free">'+fmt(d.free)+'<small>свободно</small></div></div><div class="track"><div class="used" style="width:'+Math.min(100,Math.max(0,100*(1-d.free/d.total)))+'%"></div></div><div class="trackinfo"><span>Занято '+fmt(d.total-d.free)+'</span><span>Всего '+fmt(d.total)+'</span></div></div>'
 }).join('')
}
function draw(){
 const query=$('q').value.trim().toLowerCase();
 const keys=['*',...new Set(data.drives.map(d=>d.id))];
 if(!keys.includes(filter))filter='*';
 $('filters').innerHTML=keys.map(d=>'<button data-which="'+esc(d)+'" aria-pressed="'+(filter===d)+'" class="'+(filter===d?'selected':'')+'">'+esc(d==='*'?'Все':label(d))+'</button>').join('');
 const rows=data.games.map((x,i)=>[x,i]).filter(([g])=>(filter==='*'||filter===g.drive)&&[g.name,g.home,g.path].join(' ').toLowerCase().includes(query));
 $('count').textContent=rows.length;
 const columns='<div class="grid labels"><span>Игра</span><span>Размер</span><span>Где файлы</span><span>Действие</span></div>';
 $('library').innerHTML=columns+rows.map(([g,i])=>{
  const bad=g.error||g.blocked,toSSD=role(g.target)==='SSD';
  const where=g.error?'Проверить':role(g.drive)==='Диск'?g.drive:role(g.drive)+' · '+g.drive;
  const text=bad?'Проверить':'На '+label(g.target);
  const cell=g.size!=null?fmt(g.size):g.error?'—':'<button class="bare" data-size="'+i+'" title="Подсчитать размер">'+(g.measuring?'Подсчёт…':'Размер')+'</button>';
  return '<div class="grid row"><div class="game">'+art(g)+'<button class="gameText" data-info="'+i+'" title="'+esc(g.home)+'"><span class="name">'+esc(g.name)+'</span><span class="path">'+icon(g.link?'link':'folder',14)+'<span>'+esc(g.home)+'</span></span></button></div><span class="size" id="size'+i+'">'+cell+'</span><span class="where"><span class="tag '+(g.error?'fail':role(g.drive)==='HDD'?'hdd':'')+'">'+esc(where)+'</span></span><button class="glassbtn move '+(bad?'':toSSD?'up':'down')+'" data-move="'+i+'" aria-label="'+esc(text+' · '+g.name)+'" '+(active()||pending||data.pending?'disabled':'')+'><span>'+esc(text)+'</span>'+icon(bad?'right':toSSD?'up':'down')+'</button></div>'
 }).join('')+(rows.length?'':'<div class="empty"><strong>'+(data.games.length?'Ничего не найдено':'Здесь появятся твои игры')+'</strong>'+(data.games.length?'Измени запрос или фильтр.':'Добавь папку с играми или укажи диски в настройках.')+'</div>');
 light.redraw()
}
function hold(flag){
 pending=flag;
 for(const id of ['refresh','add','settings'])$(id).disabled=!!(active()||flag);
 document.querySelectorAll('[data-move]').forEach(x=>x.disabled=!!(active()||flag||data.pending))
}
async function sizeOf(g){
 if(g.measuring||!LIVE||g.error||g.size!=null||active())return;
 g.measuring=true;
 const slot=()=>$('size'+data.games.indexOf(g));
 if(slot())slot().textContent='Подсчёт…';
 try{
  const result=await call('size',{key:g.key});
  g.size=result.size;
  if(slot())slot().textContent=fmt(g.size)
 }catch(e){if(slot()){slot().textContent='—';slot().title=e.message}g.reason=e.message}
 finally{g.measuring=false}
}
function apply(model){
 data=model;
 const v=++revision;
 diskCards();draw();light.load(model.cfg);
 notice((model.warnings||[]).join('\n'));
 if(model.pending){
  notice('Остался журнал незавершённого переноса. Проверь пути, прежде чем начинать новый.');
  $('notice').insertAdjacentHTML('beforeend',' '+action('Открыть журнал','id="review"'));
  $('review').onclick=review
 }
 if(LIVE&&!model.pending)setTimeout(async()=>{
  for(const g of data.games){
   if(v!==revision||active())return;
   if(g.size==null&&!g.error)await sizeOf(g)
  }
 },600)
}
async function refresh(){
 if(pending||active())return;
 hold(true);
 try{
  if(LIVE){
   const current=await call('status');
   if(current.id&&!current.done){showJob(current);watch();return}
   const r=await call('scan');apply(r);if(current.id&&current.done&&!$('progress').hidden)showJob(current)
  }else{
   $('progress').hidden=true;lastTask=null;filter='*';$('q').value='';apply(demoModel())
  }
 }catch(e){complain(e)}
 finally{hold(false)}
}
function close(){
 if(closing)closing();closing=null;seq++;$('dlg').close()
}
function modal(title,html){
 seq++;$('title').textContent=title;$('details').innerHTML=html;
 $('buttons').textContent='';setError('');
 if(!$('dlg').open)$('dlg').showModal();$('dlg').scrollTop=0;light.redraw();return seq
}
function btn(name,fn,cl=''){
 const e=document.createElement('button');e.textContent=name;e.className='glassbtn '+cl;
 e.onclick=async()=>{try{await fn()}catch(err){complain(err)}};$('buttons').appendChild(e);return e
}
function info(g){
 modal('Расположение игры',card(g)+'<div class="box">'+pair('Тип',g.kind)+pair('Путь для ярлыков',g.home)+(g.aliases||[]).map(x=>pair('Ещё одна ссылка',x)).join('')+pair('Где лежат файлы',g.path)+pair('Размер',fmt(g.size))+'</div><p>'+(g.link?'Значок цепочки показывает ссылку на папку игры.':'Игра находится по исходному пути.')+'</p>');
 setError(g.error||g.blocked||g.reason||'');
 btn('Закрыть',close);
 if(!g.error&&!g.blocked&&!active()&&!data.pending)btn('На '+label(g.target),()=>prepare(g),'primary')
}
function review(){
 const j=data.pending;
 modal('Проверь незавершённый перенос','<p>'+esc(j.name+' · '+j.date)+'<br>'+esc(j.step)+'</p><div class="box">'+
  [['home','Исходный путь'],['src','Прежние файлы'],['dest','Назначение'],['old','Старая копия'],['link','Временная ссылка'],['stage','Временная копия']].filter(([k],i,a)=>a.findIndex(([other])=>j[k]===j[other])===i)
  .map(([k,t])=>pair(t+(j.present.includes(k)?' · есть':' · отсутствует'),j[k])).join('')+'</div><p>Проверь папки в Проводнике. Сохрани обе копии, пока не убедишься, что все файлы доступны по исходному пути. Архивация только убирает предупреждение.</p><label class="check"><input type="checkbox" id="checked">Я проверил папки и восстановил рабочий путь.</label>');
 btn('Назад',close);
 const ack=btn('В архив',async()=>{const r=await call('ack',{id:j.id,checked:$('checked').checked});close();$('progress').hidden=true;apply(r)},'primary');
 ack.disabled=true;$('checked').onchange=e=>ack.disabled=!e.target.checked
}
async function prepare(g){
 if(g.error||g.blocked)return info(g);
 const back=g.link;
 const id=modal((back?'Вернуть на ':'Перенести на ')+label(g.target)+'?',card(g)+'<p>Проверяем состав папки и свободное место…</p>');
 btn('Отмена',close);
 try{
  const p=LIVE?await call('prepare',{key:g.key}):{size:g.size,dest:g.dest,source:g.path,free:data.drives.find(d=>d.id===g.target).free,reserve:256*1048576};
  if(id!==seq)return;
  g.size=p.size;
  const left=p.free-p.size,ok=left>=p.reserve;
  $('details').innerHTML=card(g)+'<div class="box">'+pair('Сейчас · '+fmt(g.size),p.source)+pair('После переноса',p.dest)+pair('Свободное место · '+g.target,ok?fmt(p.free)+' → '+fmt(left):'Не хватает '+fmt(p.reserve-left)+' с учётом запаса')+'</div>'+
    '<p>'+(back?'Когда копия пройдёт проверку, GameShift заменит ссылку обычной папкой. Обратная ссылка не появится.':'На месте исходной папки останется одна ссылка Junction. Ярлыки сохранят прежний путь.')+'</p>'+
    '<p class="small">Robocopy · '+cfg().threads+' пот. · '+(cfg().full?'SHA-256':'Быстрая сверка по именам, размеру и времени')+'</p>'+
    (ok?(LIVE?'<label class="check"><input id="agree" type="checkbox"><span>Игра и лаунчер закрыты. После проверки и переключения пути удалить старую копию без корзины.</span></label>':'<p class="good">Демо · Файлы на компьютере не изменятся.</p>'):'<p class="warning">Сначала освободи место на целевом диске.</p>');
  if(!ok)return;
  const run=btn(LIVE?(back?'Вернуть':'Перенести'):'Начать демо',async()=>{
   run.disabled=true;
   hold(true);
   try{
    if(LIVE){
     const result=await call('start',{key:g.key,ticket:p.ticket,agreed:$('agree').checked});
     close();showJob(result);watch()
    }else{close();simulate(g)}
    $('progress').scrollIntoView({block:'nearest',behavior:'smooth'})
   }finally{hold(false)}
  },'primary');
  if(LIVE){
   run.disabled=true;$('agree').onchange=e=>run.disabled=!e.target.checked
  }
 }catch(e){if(id===seq){$('details').innerHTML=card(g);setError(e.message)}}
}
function showJob(j){
 const first=j.id!==lastTask?.id||j.done!==lastTask?.done;
 lastTask=j;
 const bar=$('progress');bar.hidden=false;
 if(first||!$('stage')){
  bar.innerHTML='<div class="spread"><div class="progress-title"><strong id="stage"></strong><div id="phase" class="small"></div></div><button class="glassbtn" id="cancel"></button></div><div id="rail" class="track"><div class="used" id="fill"></div></div><div id="meta" class="small"></div>';
  $('cancel').onclick=async()=>{
   try{
    if(lastTask.done){bar.hidden=true;light.redraw();return}
    if(!LIVE){clearInterval(sim);showJob({...lastTask,done:true,phase:'Демо отменено',detail:'Игры остались на прежних местах.'});return}
    $('cancel').disabled=true;await call('cancel',{id:lastTask.id})
   }catch(e){complain(e)}
  };
  hold(false);draw()
 }
 $('stage').textContent=j.name;
 $('phase').textContent=j.phase+(j.done?'':' · '+Math.floor(j.percent)+' %');
 $('phase').className='small'+(j.done?(j.ok?' good':' warning'):'');
 $('cancel').textContent=j.done?'Готово':'Отменить';$('cancel').disabled=!j.done&&!j.cancel;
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
   if(j.done){apply(await call('scan'));return}
   poll=setTimeout(check,550)
  }catch(e){complain(e);poll=setTimeout(check,3500)}
 };
 poll=setTimeout(check,450)
}
function simulate(g){
 const job={id:Date.now(),name:g.name,phase:'Копирование',detail:'Демонстрация · 2 потока',percent:1,cancel:true,done:false};
 showJob(job);
 const start=performance.now();
 sim=setInterval(()=>{
  const t=Math.min(100,(performance.now()-start)/43);
  if(t<100){showJob({...job,percent:t,phase:t<72?'Копирование':t<95?'Проверка':'Переключение пути',cancel:t<95});return}
  clearInterval(sim);
  const src=data.drives.find(d=>d.id===g.drive),dst=data.drives.find(d=>d.id===g.target);
  src.free+=g.size;dst.free-=g.size;[g.dest,g.path]=[g.path,g.dest];[g.drive,g.target]=[g.target,g.drive];
  g.link=!g.link;g.kind=g.link?'Junction':'Папка';filter='*';diskCards();
  showJob({...job,phase:'Демо завершено',detail:g.link?'Сохранена одна ссылка.':'Старая ссылка снята. Новых ссылок нет.',ok:true,done:true})
 },70)
}
function options(){
 if(!cfg())return;
 const c=JSON.parse(JSON.stringify(cfg()));
 const build=()=>{
  const edit=k=>action('Выбрать','data-pick="'+k+'" '+(LIVE?'':'disabled'));
  const check=(id,title,val,off=false)=>'<label class="check"><input type="checkbox" id="'+id+'" '+(val?'checked ':'')+(off?'disabled':'')+'><span>'+esc(title)+'</span></label>';
  modal('Настройки','<p>Укажи библиотеки на SSD и HDD. Названия дисков в списке соответствуют этому выбору.</p>'+
    '<div class="box">'+pair('SSD · активные игры',c.ssd,edit('ssd'))+pair('HDD · хранение',c.hdd,edit('hdd'))+
    c.extra.map((x,i)=>pair('Дополнительная библиотека',x,'<button class="bare" aria-label="Убрать из списка" data-drop="'+i+'">'+icon('close',18)+'</button>')).join('')+
    '<div class="pair">'+action('Добавить папку','data-pick="extra" '+(LIVE?'':'disabled'))+'</div></div>'+
    '<div class="box">'+pair('Robocopy','Потоки копирования','<select id="threads" aria-label="Потоки копирования">'+[1,2,4,8,16].map(x=>'<option '+(x===c.threads?'selected':'')+'>'+x+'</option>').join('')+'</select>')+
    check('full','Сверять содержимое файлов по SHA-256',c.full)+'<p class="small">Полная проверка перечитывает обе копии. Быстрая сверяет структуру, размеры и время изменения и может пропустить повреждение данных.</p></div>'+
    '<div class="box">'+check('wall','Использовать обои Windows',c.wall,!LIVE)+pair('Оформление','Затемнение','<input type="range" id="shade" min="15" max="80" aria-label="Затемнение" value="'+c.shade+'">')+'</div>'+
    (!LIVE?'<p>Это демо. Настройки сохраняются до сброса.</p>':'<p class="small">Если обои недоступны, используется встроенный фон. Очистка списка библиотек не удаляет файлы.</p>'));
  closing=()=>light.adjust(cfg().shade);
  $('shade').oninput=e=>{c.shade=Number(e.target.value);light.adjust(c.shade)};
  $('wall').onchange=e=>c.wall=e.target.checked;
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
   $('details').insertBefore(test,$('details').querySelector('.box'));
   button.onclick=async()=>{
    button.disabled=true;log.textContent='Проверяю Robocopy и Junction…';
    try{log.textContent=(await call('selftest',{test:true})).message;log.className='good small'}
    catch(e){log.textContent=e.message;log.className='warning small'}
    finally{button.disabled=false}
   };
   btn('Выйти',async()=>{await call('close');close();document.querySelector('main').textContent='GameShift завершил работу. Вкладку можно закрыть.'},'bare')
  }
  btn('Отмена',close);
  btn('Сохранить',async()=>{
   const x=LIVE?await call('save',c):{...data,cfg:c};close();apply(x);toast('Настройки сохранены')
  },'primary')
 };
 build()
}
$('demo').hidden=LIVE;$('settings').innerHTML=icon('gear',19);
$('refresh').innerHTML=icon(LIVE?'sync':'reset',17)+'<span class="hideMobile">'+(LIVE?'Обновить':'Сбросить')+'</span>';
$('lens').innerHTML=icon('search',17);$('x').innerHTML=icon('close',21);
$('add').innerHTML=withIcon(LIVE?'plus':'gear',LIVE?'Добавить папку':'Настройки демо');
$('legend').innerHTML=withIcon('link',LIVE?'Значок цепочки отмечает ссылку. Нажми на игру, чтобы увидеть оба пути.':'Демо с вымышленными данными. Файлы не изменяются.');
$('q').oninput=draw;$('refresh').onclick=refresh;$('settings').onclick=options;
$('filters').onclick=e=>{const b=e.target.closest('button');if(b){filter=b.dataset.which;draw()}};
$('library').onclick=e=>{
 const b=e.target.closest('button');if(!b)return;
 if(b.dataset.info!=null)info(data.games[b.dataset.info]);
 if(b.dataset.size!=null)sizeOf(data.games[b.dataset.size]);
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
$('x').onclick=close;
$('dlg').oncancel=e=>{e.preventDefault();close()};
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
