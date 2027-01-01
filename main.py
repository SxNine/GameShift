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
            'threads': 2, 'full': True, 'wall': True, 'shade': 42, 'bend': 100}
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
                        and type(cfg['bend']) is int and 0<=cfg['bend']<=160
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
.button-shadow{
 position:absolute;z-index:0;inset:-1em;top:-1em;left:-1em;right:-1em;bottom:-1em;
 border-radius:999px;pointer-events:none;overflow:hidden;filter:blur(max(2px,.125em));
 transition:filter var(--time) var(--ease)
}
.button-shadow:after{
 content:"";position:absolute;top:1.5em;left:1.125em;box-sizing:border-box;
 width:calc(100% - 2.25em);height:calc(100% - 2.25em);padding:.14em;border-radius:inherit;
 background:linear-gradient(180deg,#00000065,#02061245);
 transition:top var(--time) var(--ease),opacity var(--time) var(--ease)
}
.button-wrap .glassbtn{
 --bw:1px;--wash:transparent;
 pointer-events:auto;position:relative;z-index:2;display:inline-flex;justify-content:center;align-items:center;
 color:#f9fbff;font-size:1em;font-weight:550;letter-spacing:-.24px;
 border:0;padding:0;min-height:39px;height:41px;border-radius:999px;overflow:visible;
 background:linear-gradient(-75deg,#ffffff0d,#ffffff30,#ffffff0d),var(--wash);
 box-shadow:inset 0 .125em .125em #00000014,inset 0 -.125em .125em #ffffff80,
    0 .25em .125em -.125em #0003,inset 0 0 .1em .2em #ffffff29;
 -webkit-backdrop-filter:blur(2px);backdrop-filter:blur(2px);
 transition:transform var(--time) var(--ease),box-shadow var(--time) var(--ease),backdrop-filter var(--time) var(--ease);
 -webkit-tap-highlight-color:transparent
}
.button-face{
 position:relative;display:inline-flex;align-items:center;justify-content:center;gap:8px;
 height:100%;width:100%;padding:0 1.32em;border-radius:inherit;pointer-events:none;
 text-shadow:0 .23em .065em #02051342,0 1px 3px #01061966;user-select:none;
 transition:text-shadow var(--time) var(--ease)
}
.button-face,.driveName{gap:0}
.button-face svg+span,.button-face span+svg{margin-left:8px}
.driveName svg{margin-right:8px}
@media(max-width:700px){.ops .button-face span{margin-left:0}}
.button-face:after{
 --angle-2:-45deg;
 content:"";position:absolute;inset:1px;top:1px;left:1px;bottom:1px;right:1px;
 border-radius:inherit;pointer-events:none;mix-blend-mode:screen;
 background:linear-gradient(var(--angle-2),#fff0,#ffffff73 40% 50%,#fff0 55%) 0% 50% / 200% 200% no-repeat;
 transition:background-position 500ms var(--ease),--angle-2 500ms var(--ease)
}
.glassbtn:after{
 --angle-1:-75deg;
 content:"";position:absolute;top:calc(-.5 * var(--bw));left:calc(-.5 * var(--bw));
 width:calc(100% + var(--bw));height:calc(100% + var(--bw));box-sizing:border-box;
 padding:var(--bw);border-radius:inherit;pointer-events:none;
 background:conic-gradient(from var(--angle-1),#0307188a,#03071800 5% 40%,#0307188a 50%,#03071800 60% 95%,#0307188a),linear-gradient(#ffffffa8,#ffffff7d);
 box-shadow:inset 0 0 0 .5px #fff6;
 transition:--angle-1 500ms ease
}
.button-shadow:after,.glassbtn:after{
 -webkit-mask:linear-gradient(#fff 0 0) content-box,linear-gradient(#fff 0 0);
 mask:linear-gradient(#fff 0 0) content-box,linear-gradient(#fff 0 0);
 -webkit-mask-composite:xor;mask-composite:exclude
}
.button-wrap .glassbtn:hover:not(:disabled){
 transform:scale(.975);filter:none;backdrop-filter:blur(.01em);
 box-shadow:inset 0 .125em .125em #0001,inset 0 -.125em .125em #ffffff80,0 .15em .05em -.1em #0004,inset 0 0 .05em .1em #ffffff70
}
.glassbtn:hover:not(:disabled) .button-face{text-shadow:.025em .025em .025em #02051463}
.glassbtn:hover:not(:disabled) .button-face:after{background-position:25% 50%}
.glassbtn:hover:not(:disabled):after{--angle-1:-125deg}
.glassbtn:hover:not(:disabled)+.button-shadow{filter:blur(2px)}
.glassbtn:hover:not(:disabled)+.button-shadow:after{top:1.125em}
.button-wrap:has(.glassbtn:active:not(:disabled)){transform:rotate3d(1,0,0,25deg)}
.button-wrap .glassbtn:active:not(:disabled){
 box-shadow:inset 0 .125em .125em #0001,inset 0 -.125em .125em #ffffff80,0 .125em .125em -.125em #0003,inset 0 0 .1em .25em #ffffff2f,0 .225em .05em #0001,0 .25em 0 #ffffffbf,inset 0 .25em .05em #0002
}
.glassbtn:active:not(:disabled):after{--angle-1:-75deg}
.glassbtn:active:not(:disabled) .button-face{text-shadow:.025em .25em .05em #0004}
.glassbtn:active:not(:disabled) .button-face:after{background-position:50% 15%;--angle-2:-15deg}
.glassbtn:active:not(:disabled)+.button-shadow:after{top:1.5em;opacity:.75}
.glassbtn:disabled+.button-shadow{opacity:.3}
.button-wrap .square .button-face{padding:0}
.button-wrap .move{height:39px;min-width:118px}
.button-wrap .move.up{--wash:#79bcff17}
.button-wrap .move.down{--wash:#83ffdf18}
.button-wrap .primary{--wash:#258dff77}
.button-wrap .danger{--wash:#c74e4266}
.ops .button-wrap[hidden]+.button-wrap{margin-left:0}
.pair>.button-wrap{margin-left:10px}
@supports not selector(:has(button:active)){.button-wrap .glassbtn:active:not(:disabled){transform:rotateX(25deg) scale(.975)}}
@media(max-width:890px){.button-wrap .move{min-width:101px}.button-face{padding-inline:1em}.button-wrap{font-size:13px}}
@media(max-width:700px){.button-wrap .glassbtn{height:37px;min-height:37px}.ops .button-face{padding:0}}
@media (prefers-reduced-motion:reduce){.button-wrap,.button-wrap .glassbtn{transform:none!important}.button-wrap *:after{transition:none!important}}
#grab.pan{cursor:grab;user-select:none;touch-action:none}
#grab.pan:active{cursor:grabbing}
#grab.pan *{pointer-events:none}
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
<section class="disks" id="drives"></section>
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
uniform vec2 res,point;
uniform vec4 box,crop,profile,material;
uniform float rad,scale;
uniform sampler2D wide,soft;
float luma(vec3 x){return dot(x,vec3(.2126,.7152,.0722));}
void main(){
 vec2 pos=vec2(gl_FragCoord.x,res.y-gl_FragCoord.y);
 vec2 p=(pos-box.xy)/scale,halfSize=box.zw/scale;
 float r=rad/scale;
 vec2 distanceXY=halfSize-abs(p);
 vec2 q=r-distanceXY;
 float d=r-length(max(q,0.))-min(0.,max(q.x,q.y));
 bool frame=material.w<.5;
 bool small=material.w>2.5;
 if(d<0. || (frame&&d>profile.x))discard;
 vec2 g=.5*(q+sqrt(q*q+vec2(4.)));
 vec2 normal=normalize(sign(p)*g+vec2(.0001));
 vec2 rel=p/max(halfSize,vec2(1.));
 vec2 delta=(point-pos)/scale;
 float nearLight=exp(-dot(delta,delta)/(small?5600.:41500.));
 float power=material.y*(1.+nearLight*(.075+.13*material.z));
 // Broad continuous shoulders. At the join both the displacement and its
 // first derivative go to zero. No normal discontinuity along corner bisectors.
 vec2 width=min(halfSize,vec2(profile.x));
 vec2 u=clamp(1.-distanceXY/width,0.,1.);
 vec2 curve=u*u*(1.65-.65*u);
 vec2 reach=min(halfSize*.76,vec2(profile.y))*power;
 vec2 pixel=crop.zw*scale/res;
 vec2 original=crop.xy+crop.zw*pos/res;
 vec2 space=mix(original,1.-original,step(vec2(0.),p))/pixel-distanceXY;
 // Near a monitor boundary reduce excursion smoothly, without smearing a clamped texel.
 vec2 available=max(vec2(0.),space);
 vec2 amount=min(reach,available*.92);
 vec2 shift=sign(p)*amount*curve*(1.-.24*rel.yx*rel.yx);
 // A shallow dome links the centre to the curved sides.
 float dome=1.-(1.-pow(abs(rel.x),4.))*(1.-pow(abs(rel.y),4.));
 shift+=rel*profile.w*(.18+.82*dome)*power;
 shift-=sign(p)*max(vec2(0.),reach-amount)*curve*.145;
 // Soft, local drag in the surrounding glass. Its envelope vanishes at the edge.
 if(!frame){
  shift+=delta*(.055+.065*material.z)*nearLight*power*smoothstep(0.,24.,d);
 }
 vec2 uv=original+shift*pixel;
 float roll=max(curve.x,curve.y);
 vec2 fringe=normal*pixel*.34*power*roll;
 vec3 detail=texture2D(wide,uv).rgb;
 if(roll>.01){
  detail.r=texture2D(wide,uv+fringe).r;
  detail.b=texture2D(wide,uv-fringe).b;
 }
 vec3 haze=texture2D(soft,uv).rgb;
 float f=exp(-d/(small?3.5:9.5));
 float rim=exp(-d*1.35);
 float lightness=luma(haze);
 float protect=frame?0.:.36*smoothstep(.22,.96,lightness);
 vec3 glass=mix(detail,haze,profile.z*(1.-.6*roll));
 float falloff=smoothstep(0.,1.,1.-d/profile.x);
 float shade=material.x*(1.-.4*falloff);
 glass=mix(glass,vec3(.012,.039,.102),shade)*(1.-protect);
 glass=mix(vec3(luma(glass)),glass,1.+.17*falloff);
 vec2 dir=delta/max(1.,length(delta));
 float cosine=dot(normal,normalize(vec2(-.52,-.96)+.55*nearLight*dir));
 float highlight=.18+.54*pow(max(cosine,0.),3.)+.30*pow(max(-cosine,0.),4.);
 float sheen=(.15+.75*highlight+.31*nearLight)*(.58*rim+.108*f);
 vec3 reflection=texture2D(soft,uv+normal*pixel*profile.y*.45).rgb;
 glass+=reflection*(.08*falloff+.16*f);
 glass+=vec3(.89,.94,1.)*(sheen+.073*nearLight*falloff+.065*material.z*nearLight);
 if(!frame){
  glass+=vec3(.92,.96,1.)*(.053+.025*(1.-lightness)+.029*nearLight);
  glass+=.029*vec3(.85,.91,1.)*(1.-rel.y);
 }
 float alpha=frame?smoothstep(0.,.44,falloff):smoothstep(0.,1.,d*scale);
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
   for(const name of ['res','point','box','crop','rad','scale','wide','soft','profile','material'])U[name]=gl.getUniformLocation(program,name);
   tex=[gl.createTexture(),gl.createTexture()];gl.uniform1i(U.wide,0);gl.uniform1i(U.soft,1);
   gl.enable(gl.BLEND);gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
   canvas.hidden=false;document.documentElement.classList.add('optical')
  }catch(e){fallback()}
 }
 let latest=screenFallback(),nativeOK=false,board=null,displayKey='',needsView=true,stream=null;
 let uv=[0,0,1,1];
 function mapTextures(){
  try{
   const a=board.surface,soft=document.createElement('canvas');
   soft.width=Math.ceil(a.width/3);soft.height=Math.ceil(a.height/3);
   const s=soft.getContext('2d');s.filter='blur(1.25px)';
   s.drawImage(a,0,0,soft.width,soft.height);s.filter='none';
   s.globalCompositeOperation='destination-over';s.drawImage(a,0,0,soft.width,soft.height);
   board.soft=soft;if(!gl)return;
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
  ctx.drawImage(board.surface,-W*u/du,-H*v/dv,W/du,H/dv);
  if(!gl)return;
  if(canvas.width!==W||canvas.height!==H){canvas.width=W;canvas.height=H}
  gl.viewport(0,0,W,H);gl.useProgram(program);
  gl.uniform2f(U.res,W,H);gl.uniform1f(U.scale,ratio);gl.uniform4fv(U.crop,uv)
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
 // [width of curved zone, sample reach, diffusion, dome displacement]
 const forms=[[88,53,.13,0],[74,47,.68,5],[64,32,.84,0],[19,10,.39,1.3]];
 const scroll=$('scroll');
 let shade=.42,strength=1,pressed=0,pressure=0,hover=null;
 let target=pointer,previous=0;
 function aim(x,y){
  target=[x,y];
  if(pointer[0]===-500)pointer=target
 }
 function surfaces(){
  const items=[];
  for(const el of document.querySelectorAll('main .lens,main .search,main .modes,main #progress')){
   const r=el.getBoundingClientRect();
   if(r.bottom<0||r.top>innerHeight||r.right<0||!r.height||!r.width)continue;
   const kind=el.id==='library'?2:el.classList.contains('panel')?1:3;
   const radius=kind===3?r.height*.5:(el.id==='progress'?20:29);
   items.push([r.left,r.top,r.width,r.height,radius,kind])
  }
  // Draw the window first so it never covers the interior lenses.
  const radius=document.documentElement.classList.contains('zoomed')?0:12;
  items.unshift([0,0,innerWidth,innerHeight,radius,0]);
  return items
 }
 function gpu(items){
  gl.disable(gl.SCISSOR_TEST);gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT);
  gl.enable(gl.SCISSOR_TEST);gl.uniform2f(U.point,pointer[0]*ratio,pointer[1]*ratio);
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
 // Canvas 2D: separable remapping of the same wallpaper. Nonuniform sample
 // intervals form continuous curves instead of repeating or folding pixels.
 const strip=document.createElement('canvas'),sctx=strip.getContext('2d');
 function slices(origin,length,min,max,span,reach,lo,hi){
  const half=length/2,band=Math.min(half,span);
  const a=Math.min(reach,Math.max(0,origin-lo)*.92);
  const b=Math.min(reach,Math.max(0,hi-origin-length)*.92);
  const map=p=>{
   const t=Math.max(0,1-Math.min(p-origin,origin+length-p)/band);
   const v=p<origin+half?-a:b;
   return p+v*t*t*(1.65-.65*t)
  };
  const out=[];
  let i=Math.max(min,origin),end=Math.min(max,origin+length);
  while(i<end){
   const j=Math.min(end,i>=origin+band&&i<origin+length-band?origin+length-band:i+2);
   if(j<=i)break;
   out.push([i,j-i,map(i),map(j)-map(i)]);i=j
  }
  return out
 }
 function software(items){
  const c=liteCtx;
  if(!c||!board)return;
  const W=bg.width,H=bg.height;
  if(c.canvas.width!==W||c.canvas.height!==H){c.canvas.width=W;c.canvas.height=H}
  const pad=Math.ceil(125*ratio);
  if(strip.width!==W||strip.height!==H+2*pad){strip.width=W;strip.height=H+2*pad}
  c.clearRect(0,0,W,H);
  for(const bounds of items){
   const k=bounds[5],f=forms[k];
   const [x,y,w,h,r]=bounds.slice(0,5).map(a=>Math.round(a*ratio));
   if(!w||!h)continue;
   const a=x+w,b=y+h;
   const radius=Math.min(r,w/2,h/2);
   c.save();c.beginPath();c.moveTo(x+radius,y);
   c.arcTo(a,y,a,b,radius);c.arcTo(a,b,x,b,radius);
   c.arcTo(x,b,x,y,radius);c.arcTo(x,y,a,y,radius);c.closePath();c.clip();
   const [u,v,du,dv]=uv,src=k===0?board.surface:board.soft;
   const sx=du*src.width/W,sy=dv*src.height/H;
   const extent=f[0]*ratio,reach=Math.min(f[1]*ratio*strength,w*.34,h*.34);
   const left=-u*W/du,top=-v*H/dv,right=(1-u)*W/du,bottom=(1-v)*H/dv;
   const xs=slices(x,w,0,W,extent,reach,left,right);
   const ys=slices(y,h,0,H,extent,reach,top,bottom);
   const sy0=Math.max(-pad,y-pad),sy1=Math.min(H+pad,b+pad);
   sctx.clearRect(x,sy0+pad,w,sy1-sy0);
   for(const [i,n,start,size] of xs){
    sctx.drawImage(src,(start-left)*sx,(sy0-top)*sy,size*sx,(sy1-sy0)*sy,i,sy0+pad,n,sy1-sy0)
   }
   for(const [i,n,start,size] of ys){
    c.drawImage(strip,x,start+pad,w,size,x,i,w,n)
   }
   c.fillStyle='rgba(4,11,26,'+Math.min(.9,shade+(k?.035:0))+')';
   c.fillRect(x,y,w,h);
   if(k){
    const glow=c.createLinearGradient(x,y,x,b);
    glow.addColorStop(0,'#e4f0ff28');glow.addColorStop(1,'#e6f4ff10');
    c.fillStyle=glow;c.fillRect(x,y,w,h)
   }
   const rim=c.createLinearGradient(x,y,a,b);
   rim.addColorStop(0,'#f4fcff');rim.addColorStop(.34,'#d7eaff51');
   rim.addColorStop(.68,'#b4d6ff23');rim.addColorStop(1,'#e1f8ffed');
   c.strokeStyle=rim;
   for(const [width,alpha] of [[10,.025],[3,.08],[1.5,.4]]){
    c.lineWidth=width*ratio;c.globalAlpha=alpha;c.stroke()
   }
   c.restore()
  }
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
  if(gl&&(pointer!==target||pressure!==pressed))redraw()
 }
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
 function adjust(level,amount){
  shade=level/100;strength=Number.isFinite(amount)?Math.min(1.6,Math.max(0,amount/100)):1;
  document.documentElement.style.setProperty('--shade',shade);redraw()
 }
 function useDefault(){
  if(!defaultArt)defaultArt=aurora();
  if(picture!==defaultArt)board=null;picture=defaultArt;resize()
 }
 let demoArt=null;
 function clearDemo(){demoArt=null;wallVersion++;demoPan.x=demoPan.y=0}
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
   demoArt=picture=img;board=null;resize()
  }finally{URL.revokeObjectURL(url)}
 }
 function load(cfg){
  adjust(cfg.shade,cfg.bend);const v=++wallVersion;
  if(!LIVE&&demoArt){picture=demoArt;resize();return}
  if(!LIVE||!cfg.wall){useDefault();return}
  const img=new Image();
  img.onload=()=>{if(v===wallVersion){picture=img;board=null;resize()}};
  img.onerror=()=>{if(v===wallVersion)useDefault()};
  img.src='./wall?v='+v
 }
 init();
 return {load,adjust,redraw,demoImage,clearDemo,renderer:()=>gl?'WebGL':'Canvas 2D',hasWall:()=>picture!==defaultArt}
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
  ['Call of Duty: Modern Warfare',72.91,y,y,'Call.of.Duty.Modern.Warfare.4.Campaign'],
  ['Cyberpunk 2077',85.23,c,c,'Cyberpunk 2077'],
  ['Red Dead Redemption 2',119.57,e,e,'Red Dead Redemption 2'],
  ['Forza Horizon 5',132.46,d,c,'Forza Horizon 5']
 ];
 const games=examples.map(([name,size,orig,real,f],art)=>({
  name,art,size:size*GB,home:orig+slash+f,path:real+slash+f,drive:real.slice(0,2),
  link:orig!==real,kind:orig===real?'Папка':'Junction',key:String(art),
  dest:(orig===real?(real===c?d:c):orig)+slash+f,target:orig!==real?orig.slice(0,2):real===c?'D:':'C:'
 }));
 return {cfg:{ssd:c,hdd:d,extra:[y,e],threads:2,full:true,wall:false,shade:32,bend:100},games,
  drives:[{role:'SSD',id:'C:',free:128.35*GB,total:500*GB,root:c},{role:'HDD',id:'D:',free:847.62*GB,total:2000*GB,root:d},{role:'Диск',id:'E:',free:614.25*GB,total:880.58*GB,root:e}],warnings:[]}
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
 }).join('')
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
function draw(){
 const query=$('q').value.trim().toLowerCase();
 const keys=['*',...new Set(data.drives.map(d=>d.id))];
 if(!keys.includes(filter))filter='*';
 $('filters').innerHTML=keys.map(d=>'<button data-which="'+esc(d)+'" aria-pressed="'+(filter===d)+'" class="'+(filter===d?'selected':'')+'">'+esc(d==='*'?'Все':label(d))+'</button>').join('');
 placePill();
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
 dressButtons($('library'));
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
  dressButtons($('notice'));$('review').onclick=review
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
   $('progress').hidden=true;lastTask=null;filter='*';$('q').value='';light.clearDemo();apply(demoModel())
  }
 }catch(e){complain(e)}
 finally{hold(false)}
}
function dismiss(){
 if(closing)closing();closing=null;seq++;$('dlg').close()
}
function modal(title,html){
 seq++;$('title').textContent=title;$('details').innerHTML=html;dressButtons($('details'));
 $('buttons').textContent='';setError('');
 if(!$('dlg').open)$('dlg').showModal();$('dlg').scrollTop=0;light.redraw();return seq
}
function btn(name,fn,cl=''){
 const e=document.createElement('button');e.textContent=name;e.className='glassbtn '+cl;
 e.onclick=async()=>{try{await fn()}catch(err){complain(err)}};$('buttons').appendChild(e);glassButton(e);return e
}
function info(g){
 modal('Расположение игры',card(g)+'<div class="box">'+pair('Тип',g.kind)+pair('Путь для ярлыков',g.home)+(g.aliases||[]).map(x=>pair('Ещё одна ссылка',x)).join('')+pair('Где лежат файлы',g.path)+pair('Размер',fmt(g.size))+'</div><p>'+(g.link?'Значок цепочки показывает ссылку на папку игры.':'Игра находится по исходному пути.')+'</p>');
 setError(g.error||g.blocked||g.reason||'');
 btn('Закрыть',dismiss);
 if(!g.error&&!g.blocked&&!active()&&!data.pending)btn('На '+label(g.target),()=>prepare(g),'primary')
}
function review(){
 const j=data.pending;
 modal('Проверь незавершённый перенос','<p>'+esc(j.name+' · '+j.date)+'<br>'+esc(j.step)+'</p><div class="box">'+
  [['home','Исходный путь'],['src','Прежние файлы'],['dest','Назначение'],['old','Старая копия'],['link','Временная ссылка'],['stage','Временная копия']].filter(([k],i,a)=>a.findIndex(([other])=>j[k]===j[other])===i)
  .map(([k,t])=>pair(t+(j.present.includes(k)?' · есть':' · отсутствует'),j[k])).join('')+'</div><p>Проверь папки в Проводнике. Сохрани обе копии, пока не убедишься, что все файлы доступны по исходному пути. Архивация только убирает предупреждение.</p><label class="check"><input type="checkbox" id="checked">Я проверил папки и восстановил рабочий путь.</label>');
 btn('Назад',dismiss);
 const ack=btn('В архив',async()=>{const r=await call('ack',{id:j.id,checked:$('checked').checked});dismiss();$('progress').hidden=true;apply(r)},'primary');
 ack.disabled=true;$('checked').onchange=e=>ack.disabled=!e.target.checked
}
async function prepare(g){
 if(g.error||g.blocked)return info(g);
 const back=g.link;
 const id=modal((back?'Вернуть на ':'Перенести на ')+label(g.target)+'?',card(g)+'<p>Проверяем состав папки и свободное место…</p>');
 btn('Отмена',dismiss);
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
     dismiss();showJob(result);watch()
    }else{dismiss();simulate(g)}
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
  glassButton($('cancel'));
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
 if(!Number.isFinite(c.bend))c.bend=100;
 const slider=(id,label,min,max)=>'<div class="tuning"><input type="range" id="'+id+'" min="'+min+'" max="'+max+'" aria-label="'+label+'" value="'+c[id]+'"><output id="out-'+id+'" for="'+id+'">'+c[id]+'%</output></div>';
 const build=()=>{
  const edit=k=>action('Выбрать','data-pick="'+k+'" '+(LIVE?'':'disabled'));
  const check=(id,title,val,off=false)=>'<label class="check"><input type="checkbox" id="'+id+'" '+(val?'checked ':'')+(off?'disabled':'')+'><span>'+esc(title)+'</span></label>';
  modal('Настройки','<div class="box">'+(LIVE?check('wall','Использовать обои Windows',c.wall):'')
     +pair('Liquid Glass · '+light.renderer(),'Преломление',slider('bend','Преломление',0,160))
     +pair('Оформление','Затемнение',slider('shade','Затемнение',15,80))+'</div>'+
    '<p>Укажи библиотеки на SSD и HDD. Названия дисков в списке соответствуют этому выбору.</p>'+
    '<div class="box">'+pair('SSD · активные игры',c.ssd,edit('ssd'))+pair('HDD · хранение',c.hdd,edit('hdd'))+
    c.extra.map((x,i)=>pair('Дополнительная библиотека',x,'<button class="bare" aria-label="Убрать из списка" data-drop="'+i+'">'+icon('close',18)+'</button>')).join('')+
    '<div class="pair">'+action('Добавить папку','data-pick="extra" '+(LIVE?'':'disabled'))+'</div></div>'+
    '<div class="box">'+pair('Robocopy','Потоки копирования','<select id="threads" aria-label="Потоки копирования">'+[1,2,4,8,16].map(x=>'<option '+(x===c.threads?'selected':'')+'>'+x+'</option>').join('')+'</select>')+
    check('full','Сверять содержимое файлов по SHA-256',c.full)+'<p class="small">Полная проверка перечитывает обе копии. Быстрая сверяет структуру, размеры и время изменения и может пропустить повреждение данных.</p></div>'+
    (!LIVE?'<p>Это демо. Настройки сохраняются до сброса.</p>':'<p class="small">Если обои недоступны, используется встроенный фон. Очистка списка библиотек не удаляет файлы.</p>'));
  closing=()=>light.adjust(cfg().shade,cfg().bend);
  for(const id of ['shade','bend'])$(id).oninput=e=>{
   c[id]=Number(e.target.value);
   $('out-'+id).textContent=c[id]+'%';
   light.adjust(c.shade,c.bend)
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
