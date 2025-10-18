#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
zxcRasvetAV — расширенный терминальный набор утилит (русская локализация)
Версия: 1.2 — 13 утилит, включая Elevated-aware Terminal (без помощи в эскалации прав)
Безопасность: все опасные операции требуют явного подтверждения YES.
"""

from __future__ import annotations
import os
import sys
import time
import json
import shutil
import hashlib
import platform
import subprocess
import socket
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple

# Optional libs
try:
    import psutil
except Exception:
    psutil = None

try:
    from colorama import init as colorama_init, Fore, Style
except Exception:
    colorama_init = lambda: None
    class _C:
        def __getattr__(self, name): return ""
    Fore = Style = _C()

try:
    import pyfiglet
except Exception:
    pyfiglet = None

try:
    from tqdm import tqdm
except Exception:
    tqdm = None

try:
    import requests
except Exception:
    requests = None

colorama_init()

# ========== Конфигурация ==========
BASE_NAME = "zxcRasvetAV"
REPORT_JSON = f"{BASE_NAME}_report.json"
LOG_FILE = f"{BASE_NAME}_log.txt"
QUARANTINE_DIR = f"{BASE_NAME}_quarantine"
SIGNATURES_FILE = f"{BASE_NAME}_signatures.json"
EMBEDDED_SIGS = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {"name":"EMPTY_FILE","notes":"demo"}
}
SUSPICIOUS_EXT = {".exe", ".dll", ".scr", ".bat", ".cmd", ".vbs", ".js", ".msi"}
DEFAULT_THREADS = max(2, (os.cpu_count() or 2)//2)
VT_ENV = "VT_API_KEY"
LOCAL_API_FILE = Path(__file__).parent / "api_key.txt"

# ========== Логирование ==========
def log(msg: str) -> None:
    ts = datetime.utcnow().isoformat()
    line = f"[{ts}] {msg}\n"
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass
    print(Fore.CYAN + line.strip() + Style.RESET_ALL)

# ========== Отображение ==========
def human(n:int)->str:
    for unit in ("B","KB","MB","GB","TB"):
        if n < 1024:
            return f"{n}{unit}"
        n//=1024
    return f"{n}PB"

def clear_screen():
    if platform.system().lower().startswith("windows"):
        os.system("cls")
    else:
        os.system("clear")

def print_banner():
    clear_screen()
    try:
        if pyfiglet:
            print(Fore.CYAN + pyfiglet.figlet_format(BASE_NAME) + Style.RESET_ALL)
        else:
            print(Fore.CYAN + f"=== {BASE_NAME} ===" + Style.RESET_ALL)
    except Exception:
        print(Fore.CYAN + f"=== {BASE_NAME} ===" + Style.RESET_ALL)
    print(Fore.GREEN + "Терминальный набор утилит — ничего не выполнится без вашего подтверждения.\n" + Style.RESET_ALL)

def startup_loading(duration: float = 1.2):
    try:
        if tqdm:
            steps = 30
            for _ in tqdm(range(steps), desc="Загрузка", ncols=60):
                time.sleep(duration/steps)
            print()
            return
    except Exception:
        pass
    spinner = "|/-\\"
    end = time.time() + duration
    idx = 0
    sys.stdout.write("Загрузка ")
    sys.stdout.flush()
    while time.time() < end:
        sys.stdout.write(spinner[idx % len(spinner)])
        sys.stdout.flush()
        time.sleep(0.06)
        sys.stdout.write("\b")
        idx += 1
    sys.stdout.write(" OK\n")

# ========== Сигнатуры и карантин ==========
def load_signatures() -> Dict[str,Any]:
    sigs = dict(EMBEDDED_SIGS)
    p = Path(__file__).parent / SIGNATURES_FILE
    if p.exists():
        try:
            with p.open("r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    sigs.update(data)
        except Exception as e:
            log(f"Ошибка загрузки сигнатур: {e}")
    return sigs

def make_quarantine_dir() -> Path:
    q = Path(__file__).parent / QUARANTINE_DIR
    q.mkdir(parents=True, exist_ok=True)
    return q

def move_to_quarantine(src: Path) -> Tuple[bool,str]:
    try:
        q = make_quarantine_dir()
        ts = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
        dest = q / f"{ts}_{src.name}"
        try:
            shutil.move(str(src), str(dest))
        except Exception:
            shutil.copy2(str(src), str(dest))
            try:
                if src.is_dir():
                    shutil.rmtree(src)
                else:
                    src.unlink(missing_ok=True)
            except Exception:
                pass
        return True, str(dest)
    except Exception as e:
        return False, str(e)

# ========== Хеши и эвристики ==========
def sha256_file(path: Path, chunk:int=8192) -> Tuple[Optional[str], Optional[str]]:
    try:
        h = hashlib.sha256()
        with path.open("rb") as f:
            while True:
                b = f.read(chunk)
                if not b:
                    break
                h.update(b)
        return h.hexdigest(), None
    except Exception as e:
        return None, str(e)

def heuristics(path: Path) -> List[str]:
    notes=[]
    try:
        ext = path.suffix.lower()
        size = path.stat().st_size
        if ext in SUSPICIOUS_EXT:
            notes.append(f"Подозрительное расширение: {ext}")
        if ext in {".exe",".dll"} and size < 10*1024:
            notes.append("Крошечный исполняемый файл (<10KB)")
        parts = [p.lower() for p in path.parts]
        if "temp" in parts or "tmp" in parts or "downloads" in parts:
            notes.append("Расположен в tmp/Downloads")
        try:
            with path.open("rb") as f:
                sample = f.read(4096)
            if sample:
                uniq = len(set(sample))
                if uniq > 200 and size < 100*1024*1024:
                    notes.append("Высокое разнообразие байт в начале (возможно упакован)")
        except Exception:
            pass
    except Exception:
        notes.append("heuristic-failed")
    return notes

# ========== Сбор файлов ==========
def collect_files(target: Path, pattern_ext:List[str]=None, limit:int=0):
    res=[]
    for root, _, files in os.walk(str(target)):
        for fn in files:
            try:
                p = Path(root) / fn
                if p.is_symlink():
                    continue
                if pattern_ext:
                    if p.suffix.lower() not in pattern_ext:
                        continue
                res.append(p)
                if limit and len(res)>=limit:
                    return res
            except Exception:
                continue
    return res

# ========== VirusTotal (опционально) ==========
def vt_get_key_from_file() -> Optional[str]:
    try:
        if LOCAL_API_FILE.exists():
            return LOCAL_API_FILE.read_text(encoding="utf-8").strip()
    except Exception:
        pass
    return None

def setup_virustotal_key_interactive() -> None:
    if os.environ.get(VT_ENV):
        print(Fore.GREEN + "[✔] Ключ VirusTotal найден в окружении." + Style.RESET_ALL)
        return
    key = vt_get_key_from_file()
    if key:
        os.environ[VT_ENV] = key
        print(Fore.GREEN + "[✔] Ключ VirusTotal загружен из api_key.txt." + Style.RESET_ALL)
        return
    print(Fore.CYAN + "Если есть ключ VirusTotal, введите его (опционально)." + Style.RESET_ALL)
    k = input("Введите API ключ VirusTotal (или Enter для пропуска): ").strip()
    if k:
        try:
            LOCAL_API_FILE.write_text(k, encoding="utf-8")
            os.environ[VT_ENV] = k
            print(Fore.GREEN + "[✔] Ключ сохранён в api_key.txt" + Style.RESET_ALL)
        except Exception as e:
            print(Fore.RED + f"[!] Не удалось сохранить ключ: {e}" + Style.RESET_ALL)
    else:
        print(Fore.YELLOW + "[!] Пропущена настройка VirusTotal." + Style.RESET_ALL)

def vt_query_file_sha(sha: str) -> Dict[str,Any]:
    res = {"status":"no_api_or_no_requests"}
    key = os.environ.get(VT_ENV)
    if not key or not requests:
        return res
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/files/{sha}", headers={"x-apikey":key}, timeout=12)
        res["status_code"] = r.status_code
        try:
            res["json_head"] = r.json()
        except Exception:
            res["text_head"] = r.text[:500]
        return res
    except Exception as e:
        return {"status":"error","error":str(e)}

# ========== Scan worker ==========
def scan_worker(path: Path, sigs: Dict[str,Any], quarantine:bool=False, vt_check:bool=False) -> Dict[str,Any]:
    out = {"path":str(path), "timestamp":datetime.utcnow().isoformat()}
    h, err = sha256_file(path)
    if err:
        out["error"]=err
        return out
    out["sha256"]=h
    try:
        out["size"]=path.stat().st_size
    except Exception:
        out["size"]=None
    if h in sigs:
        out["sig_hit"]=sigs[h]
    heur = heuristics(path)
    if heur:
        out["heur"]=heur
    if quarantine and (out.get("sig_hit") or heur):
        ok, info = move_to_quarantine(path)
        out["quarantined"] = {"ok":ok, "info":info}
        if ok:
            log(f"В карантин: {path} -> {info}")
        else:
            log(f"Не удалось поместить в карантин {path}: {info}")
    if vt_check and requests:
        key = os.environ.get(VT_ENV)
        if key:
            try:
                r = requests.get(f"https://www.virustotal.com/api/v3/files/{h}", headers={"x-apikey":key}, timeout=10)
                out["vt"] = {"status": r.status_code, "body_head": r.text[:500]}
            except Exception as e:
                out["vt"] = {"error": str(e)}
    return out

# ========== Процессы ==========
def list_suspicious_processes() -> List[Dict[str,Any]]:
    if not psutil:
        return [{"error":"psutil not установлен"}]
    suspects=[]
    for proc in psutil.process_iter(["pid","name","exe","cmdline","username"]):
        try:
            info = proc.info
            name = info.get("name","")
            pid = info.get("pid")
            exe = info.get("exe") or ""
            cmd = " ".join(info.get("cmdline") or [])
            notes=[]
            if exe and ("temp" in exe.lower() or "downloads" in exe.lower() or "tmp" in exe.lower()):
                notes.append("Запущен из temp/Downloads")
            if not exe:
                notes.append("Нет пути к исполняемому файлу")
            if name and any(s in name.lower() for s in ["updater","launcher","unknown","weird"]):
                notes.append("Подозрительное имя")
            if notes:
                suspects.append({"pid":pid, "name":name, "exe":exe, "cmd":cmd, "notes":notes})
        except Exception:
            pass
    return suspects

# ========== Автозапуски ==========
def find_autoruns() -> Dict[str,Any]:
    osname = platform.system().lower()
    info = {"platform": osname, "autoruns": []}
    if osname.startswith("windows"):
        try:
            import winreg
            keys = [
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run")
            ]
            for hive, sub in keys:
                try:
                    k = winreg.OpenKey(hive, sub)
                    i=0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(k, i)
                            info["autoruns"].append({"type":"registry","key":sub,"name":name,"value":val})
                            i+=1
                        except OSError:
                            break
                except Exception:
                    continue
        except Exception:
            info["autoruns"].append({"error":"winreg-unavailable"})
        try:
            appdata = os.environ.get("APPDATA")
            if appdata:
                p = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
                if p.exists():
                    for item in p.iterdir():
                        info["autoruns"].append({"type":"startup-folder", "path":str(item)})
        except Exception:
            pass
    else:
        try:
            out = subprocess.run(["crontab","-l"], capture_output=True, text=True)
            if out.returncode == 0 and out.stdout.strip():
                info["autoruns"].append({"type":"crontab","content": out.stdout.strip()})
        except Exception:
            pass
        try:
            out = subprocess.run(["systemctl","--user","list-unit-files","--type=service","--no-pager"], capture_output=True, text=True)
            if out.returncode == 0 and out.stdout.strip():
                info["autoruns"].append({"type":"systemd-user","content": out.stdout.strip().splitlines()[:40]})
        except Exception:
            pass
    return info

# ========== Сеть ==========
def list_network_connections() -> List[Dict[str,Any]]:
    if not psutil:
        return [{"error":"psutil not установлен"}]
    res=[]
    try:
        for c in psutil.net_connections(kind="inet"):
            l = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
            r = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
            pid = c.pid
            proc = None
            try:
                if pid:
                    proc = psutil.Process(pid).name()
            except Exception:
                proc = None
            notes=[]
            if c.raddr and c.raddr.ip and not c.raddr.ip.startswith(("127.","10.","192.168.","172.")):
                notes.append("Внешнее соединение")
            res.append({"laddr":l, "raddr":r, "status":c.status, "pid":pid, "proc":proc, "notes":notes})
    except Exception as e:
        res.append({"error":str(e)})
    return res

# ========== Интерактивное удаление ==========
def interactive_delete(paths: List[str]) -> None:
    if not paths:
        print("Нет файлов для удаления.")
        return
    print("Файлы для удаления:")
    for p in paths:
        print(" -", p)
    print("\nВведите YES чтобы безвозвратно удалить перечисленные файлы.")
    c = input("Подтвердите: ").strip()
    if c != "YES":
        print("Отменено.")
        return
    deleted=0; errors=[]
    for p in paths:
        try:
            pp = Path(p)
            if pp.is_dir():
                shutil.rmtree(pp)
            else:
                pp.unlink(missing_ok=True)
            deleted+=1
        except Exception as e:
            errors.append((p,str(e)))
    print(f"Удалено {deleted} элементов.")
    if errors:
        print("Ошибки:", errors)
    log(f"Interactive delete: {deleted} deleted, errors: {errors}")

# ========== Очистка временных ==========
def clean_temp_interactive() -> None:
    candidates=[]
    if platform.system().lower().startswith("windows"):
        tmp = os.environ.get("TEMP") or os.environ.get("TMP")
        if tmp:
            candidates.append(Path(tmp))
        downloads = Path.home() / "Downloads"
        if downloads.exists():
            candidates.append(downloads)
        desktop = Path.home() / "Desktop"
        if desktop.exists():
            candidates.append(desktop)
    else:
        candidates.extend([Path("/tmp"), Path.home()/".cache", Path.home()/ "Downloads", Path.home()/ "Desktop"])
    if not candidates:
        print("Нет доступных папок для очистки.")
        return
    print("Кандидаты для очистки:")
    for i,p in enumerate(candidates):
        print(f"[{i}] {p}")
    sel = input("Выберите индекс для очистки или Enter для выхода: ").strip()
    if sel == "":
        return
    try:
        idx = int(sel)
        target = candidates[idx]
    except Exception:
        print("Неверный выбор.")
        return
    days_str = input("Удалять файлы старше сколько дней? (по умолчанию 7): ").strip() or "7"
    try:
        days = int(days_str)
    except:
        days = 7
    cutoff = time.time() - days*86400
    to_delete=[]
    for root, dirs, files in os.walk(str(target)):
        for fn in files:
            try:
                p = Path(root) / fn
                if p.stat().st_mtime < cutoff:
                    to_delete.append(str(p))
            except Exception:
                continue
    print(f"Найдено {len(to_delete)} файлов старше {days} дней в {target}.")
    if not to_delete:
        return
    confirm = input("Введите YES для безвозвратного удаления: ").strip()
    if confirm != "YES":
        print("Отменено.")
        return
    deleted=0; errors=[]
    for t in to_delete:
        try:
            Path(t).unlink(missing_ok=True)
            deleted+=1
        except Exception as e:
            errors.append((t,str(e)))
    print(f"Удалено {deleted} файлов. Ошибок: {len(errors)}")
    log(f"Temp cleaner: deleted {deleted}, errors: {len(errors)}")

# ========== Карантин ==========
def quarantine_manager():
    q = Path(__file__).parent / QUARANTINE_DIR
    if not q.exists() or not any(q.iterdir()):
        print("Карантин пуст.")
        return
    items = sorted([p for p in q.iterdir()])
    for i,p in enumerate(items):
        size = human(p.stat().st_size) if p.exists() else "n/a"
        print(f"[{i}] {p.name} Размер: {size}")
    sel = input("Введите 'r <i>' восстановить, 'd <i>' удалить, 'purge' очистить всё, или Enter: ").strip()
    if not sel:
        return
    if sel.startswith("r "):
        try:
            idx = int(sel.split()[1]); p = items[idx]
            dest = input("Путь для восстановления (или Enter для текущей папки): ").strip() or "."
            try:
                shutil.move(str(p), str(Path(dest)/p.name))
                print("Восстановлено.")
                log(f"Восстановлен {p} -> {dest}")
            except Exception as e:
                print("Restore failed:", e)
        except Exception as e:
            print("Invalid:", e)
        return
    if sel.startswith("d "):
        try:
            idx = int(sel.split()[1]); p = items[idx]
            confirm = input(f"Delete {p}? Type YES: ").strip()
            if confirm == "YES":
                try:
                    if p.is_dir(): shutil.rmtree(p)
                    else: p.unlink(missing_ok=True)
                    print("Deleted.")
                    log(f"Deleted quarantine item {p}")
                except Exception as e:
                    print("Failed:", e)
        except Exception as e:
            print("Invalid:", e)
        return
    if sel == "purge":
        purge_quarantine_interactive()
        return

# ========== Экспорт отчётов ==========
def save_report(data: Dict[str,Any], name: str = REPORT_JSON) -> None:
    try:
        with open(name, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        log(f"Отчёт сохранён: {name}")
    except Exception as e:
        log(f"Не удалось сохранить отчёт: {e}")

# ========== Дополнительные утилиты ==========
def compute_hash():
    path = input("Путь к файлу: ").strip('"')
    p = Path(path)
    if not p.exists():
        print("Файл не найден.")
        return
    h, err = sha256_file(p)
    if err:
        print("Ошибка:", err)
    else:
        print("SHA256:", h)

def scan_by_extension():
    path_in = input("Папка (Enter = текущая): ").strip() or "."
    ext_in = input("Расширения через запятую (например .exe,.dll) : ").strip()
    if not ext_in:
        print("Нет расширений.")
        return
    exts = [e.strip().lower() if e.strip().startswith(".") else "."+e.strip().lower() for e in ext_in.split(",")]
    limit_str = input("Лимит файлов (0 = все): ").strip() or "0"
    try:
        limit = int(limit_str)
    except:
        limit = 0
    target = Path(path_in).expanduser().resolve()
    if not target.exists():
        print("Папка не найдена:", target)
        return
    files = collect_files(target, pattern_ext=exts, limit=limit)
    print(f"Найдено {len(files)} файлов. Запуск сканирования...")
    sigs = load_signatures()
    results=[]
    if tqdm:
        it = tqdm(files, desc="Сканирование", ncols=60)
        for p in it:
            results.append(scan_worker(p, sigs, quarantine=False, vt_check=False))
    else:
        for p in files:
            results.append(scan_worker(p, sigs, quarantine=False, vt_check=False))
    save_report({"time": datetime.utcnow().isoformat(), "type":"ext_scan", "target":str(target), "results":results})

def simple_port_scanner():
    host = input("Хост или IP (по умолчанию localhost): ").strip() or "127.0.0.1"
    ports = input("Порты (диапазон 1-1024 или '20-25,80,443'): ").strip()
    if not ports:
        print("Нет портов для сканирования.")
        return
    port_set = set()
    for part in ports.split(","):
        part = part.strip()
        if "-" in part:
            a,b = part.split("-",1)
            try:
                a=int(a); b=int(b)
                for p in range(max(1,a), min(65535,b)+1):
                    port_set.add(p)
            except:
                pass
        else:
            try:
                port_set.add(int(part))
            except:
                pass
    if not port_set:
        print("Нет корректных портов.")
        return
    print(f"Сканирование {len(port_set)} портов на {host} (мягкий режим, таймаут 0.4s)")
    open_ports=[]
    for port in sorted(port_set):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.4)
            try:
                res = s.connect_ex((host, port))
                if res == 0:
                    open_ports.append(port)
            except Exception:
                pass
    print(f"Открытые порты: {open_ports if open_ports else 'не обнаружено'}")

def view_logs():
    p = Path(LOG_FILE)
    if not p.exists():
        print("Лог-файл не найден.")
        return
    print(f"--- Логи ({p}) ---\n")
    try:
        with p.open("r", encoding="utf-8") as f:
            data = f.read().splitlines()[-200:]
            print("\n".join(data))
    except Exception as e:
        print("Ошибка чтения логов:", e)

# ========== Elevated-aware Terminal (без эскалации прав) ==========
def is_running_as_admin() -> bool:
    try:
        if platform.system().lower().startswith("windows"):
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        else:
            return os.geteuid() == 0
    except Exception:
        return False

DANGEROUS_PATTERNS = ["rm -rf", "rd /s /q", "format ", "del /f", "shutdown", "reboot", "poweroff", ":(){:|:&};:"]

def elevated_terminal():
    print(Fore.CYAN + "\n== Терминал (Elevated-aware) ==" + Style.RESET_ALL)
    admin = is_running_as_admin()
    if admin:
        print(Fore.GREEN + "Запущено с правами администратора." + Style.RESET_ALL)
    else:
        print(Fore.YELLOW + "Программа не запущена от имени администратора." + Style.RESET_ALL)
        print("Чтобы выполнять действия от admin, перезапустите программу 'Запуск от имени администратора' в Windows\n"
              "или 'sudo' в Linux/Unix.")
    print("В терминале можно вводить команды. Введите 'exit' для выхода.\n"
          "Перед выполнением потенциально опасных команд потребуется дополнительное подтверждение.")
    while True:
        try:
            cmd = input(Fore.YELLOW + ("ADMIN> " if admin else "USER> ") + Style.RESET_ALL).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not cmd:
            continue
        if cmd.lower() in ("exit","quit"):
            break
        # check dangerous
        low = cmd.lower()
        dangerous = any(pat in low for pat in DANGEROUS_PATTERNS)
        if dangerous:
            print(Fore.RED + "Команда потенциально опасна и требует подтверждения." + Style.RESET_ALL)
            confirm = input("Введите YES чтобы выполнить: ").strip()
            if confirm != "YES":
                print("Отмена.")
                continue
        # Execute command
        try:
            if platform.system().lower().startswith("windows"):
                # use shell=True to allow built-in commands; but pass as string
                res = subprocess.run(cmd, shell=True)
            else:
                res = subprocess.run(cmd, shell=True, executable="/bin/bash")
        except Exception as e:
            print("Ошибка при выполнении команды:", e)

# ========== Menu actions (13 items) ==========
def action_scan_exes():
    print(Fore.CYAN + "\n== Сканер .exe файлов ==" + Style.RESET_ALL)
    path_in = input("Папка (Enter = текущая): ").strip() or "."
    limit_str = input("Лимит (0 = все): ").strip() or "0"
    try:
        limit = int(limit_str)
    except:
        limit = 0
    quarantine_ans = input("Автокарантин подозрительных? (y/N): ").strip().lower()
    quarantine = quarantine_ans == "y"
    vt_ans = input("Проверять VirusTotal? (y/N): ").strip().lower()
    vt = vt_ans == "y"
    pattern = [".exe"]
    target = Path(path_in).expanduser().resolve()
    if not target.exists():
        print("Папка не найдена:", target)
        return
    sigs = load_signatures()
    files = collect_files(target, pattern_ext=pattern, limit=limit)
    print(f"Найдено {len(files)} файлов .exe. Начинаю сканирование...")
    results=[]
    if tqdm:
        it = tqdm(files, desc="Сканирование EXE", ncols=60)
        for p in it:
            print(Fore.YELLOW + f"Проверка: {p}" + Style.RESET_ALL)
            r = scan_worker(p, sigs, quarantine=quarantine, vt_check=vt)
            results.append(r)
    else:
        for p in files:
            r = scan_worker(p, sigs, quarantine=quarantine, vt_check=vt)
            results.append(r)
            print(Fore.YELLOW + f"Проверено: {p}" + Style.RESET_ALL)
    hits = [r for r in results if r.get("sig_hit") or r.get("heur")]
    print(Fore.GREEN + f"\nСканирование завершено. Просканировано: {len(results)}. Подозрительных: {len(hits)}" + Style.RESET_ALL)
    if hits:
        for h in hits[:200]:
            print(" -", h.get("path"))
    report = {"time": datetime.utcnow().isoformat(), "type":"exe_scan", "target":str(target), "results":results}
    save_report(report)

def action_process_manager():
    print(Fore.CYAN + "\n== Менеджер процессов ==" + Style.RESET_ALL)
    if not psutil:
        print("psutil не установлен. Установите: pip install psutil")
        return
    procs = list_suspicious_processes()
    if not procs:
        print("Подозрительных процессов не найдено.")
        return
    for i,p in enumerate(procs):
        print(f"[{i}] PID {p.get('pid')} Имя: {p.get('name')} Приметы: {p.get('notes')}")
    sel = input("Индекс для деталей, 'k <index>' чтобы убить процесс, Enter для выхода: ").strip()
    if not sel:
        return
    if sel.startswith("k "):
        try:
            idx = int(sel.split()[1])
            item = procs[idx]
            pid = item.get("pid")
            confirm = input(f"Убить PID {pid}? Введите YES: ").strip()
            if confirm == "YES":
                try:
                    psutil.Process(pid).kill()
                    print("Процесс убит.")
                    log(f"Killed process PID {pid}")
                except Exception as e:
                    print("Не удалось убить процесс:", e)
            else:
                print("Отмена.")
        except Exception as e:
            print("Ошибка:", e)
        return
    try:
        idx = int(sel)
        print(json.dumps(procs[idx], ensure_ascii=False, indent=2))
    except Exception as e:
        print("Неверный ввод:", e)

def action_autoruns():
    print(Fore.CYAN + "\n== Автозапуск ==" + Style.RESET_ALL)
    ar = find_autoruns()
    if not ar.get("autoruns"):
        print("Не обнаружено автозапусков или доступ запрещён.")
        return
    for i,a in enumerate(ar["autoruns"][:200]):
        print(f"[{i}] {a}")

def action_network():
    print(Fore.CYAN + "\n== Сетевые соединения ==" + Style.RESET_ALL)
    nets = list_network_connections()
    for n in nets[:200]:
        print(f" - {n.get('laddr')} -> {n.get('raddr')} [{n.get('status')}] pid:{n.get('pid')} proc:{n.get('proc')} notes:{n.get('notes')}")

def action_clean_temp():
    print(Fore.CYAN + "\n== Очистка временных файлов ==" + Style.RESET_ALL)
    clean_temp_interactive()

def action_quarantine_manager():
    print(Fore.CYAN + "\n== Менеджер карантина ==" + Style.RESET_ALL)
    quarantine_manager()

def action_sys_info():
    print(Fore.CYAN + "\n== Системная информация ==" + Style.RESET_ALL)
    print("Платформа:", platform.platform())
    print("Машина:", platform.machine())
    print("Процессор:", platform.processor())
    try:
        import psutil as _p
        print("CPU cores:", _p.cpu_count(logical=False), "logical:", _p.cpu_count())
        mem = _p.virtual_memory(); print("Memory:", f"{human(mem.total)} total, {human(mem.available)} available")
    except Exception:
        pass

def action_export_report():
    print(Fore.CYAN + "\n== Экспорт последнего отчёта ==" + Style.RESET_ALL)
    p = Path(REPORT_JSON)
    if not p.exists():
        print("Отчёт не найден.")
        return
    print(f"Отчёт: {p}")
    copy_to = input("Копировать в путь (или Enter чтобы пропустить): ").strip()
    if copy_to:
        try:
            shutil.copy2(str(p), copy_to)
            print("Скопировано.")
        except Exception as e:
            print("Ошибка:", e)

def action_hash_utility():
    compute_hash()

def action_scan_by_ext():
    scan_by_extension()

def action_port_scan():
    simple_port_scanner()

def action_view_logs():
    view_logs()

def action_terminal():
    elevated_terminal()

# ========== Главное меню (13 утилит) ==========
MENU = [
    ("1. Сканер .exe файлов (глубокое сканирование)", action_scan_exes),
    ("2. Менеджер процессов (просмотр, убийство)", action_process_manager),
    ("3. Автозапуск (реестр / crontab / systemd)", action_autoruns),
    ("4. Сетевые подключения (просмотр)", action_network),
    ("5. Очистка временных файлов (интерактивно)", action_clean_temp),
    ("6. Менеджер карантина (восстановление/удаление/purge)", action_quarantine_manager),
    ("7. Системная информация", action_sys_info),
    ("8. Экспорт / Сохранить отчёт", action_export_report),
    ("9. Хеш-файл (SHA256)", action_hash_utility),
    ("10. Сканирование по расширениям (массово)", action_scan_by_ext),
    ("11. Порт-сканер (мягкий режим)", action_port_scan),
    ("12. Просмотр логов", action_view_logs),
    ("13. Терминал (Elevated-aware) — выполняет локальные команды", action_terminal),
]

def show_menu():
    print_banner()
    for title, _ in MENU:
        print(title)
    print("\n0. Выход")

def main_loop():
    startup_loading()
    setup_virustotal_key_interactive()
    while True:
        show_menu()
        sel = input("\nВыберите номер (0 для выхода): ").strip()
        if sel == "0":
            print("Выход. До свидания.")
            break
        try:
            idx = int(sel) - 1
            if idx < 0 or idx >= len(MENU):
                print("Неверный выбор.")
                time.sleep(0.5)
                continue
            action = MENU[idx][1]
            action()
        except ValueError:
            print("Введите число.")
            time.sleep(0.3)
        except Exception as e:
            print("Ошибка при выполнении:", e)
            log(f"Action error: {e}")
        input("\nНажмите Enter, чтобы вернуться в меню...")

if __name__ == "__main__":
    try:
        main_loop()
    except KeyboardInterrupt:
        print("\nПрервано. До свидания.")
