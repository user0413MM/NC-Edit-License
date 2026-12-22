#!/usr/bin/env python3
"""NC Fingerprint / Debian 12. Linux offline license / first NIC + root disk."""
import argparse
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

SCHEMA = "nc-edit.fp-test/1"
STANDARD = "disk-pci-v1"  # Same domain and order as 1.2.
COMPAT = "disk-serial-pci-v1"
MODES = {"standard": "标准模式", "compatible": "兼容模式", "unavailable": "不可用"}
SYS = Path("/sys")
BLOCK = SYS / "class/block"
FIRST_PCI = "0000:01:00.0"
NAMES = {"root_serial": "系统盘序列号", "root_wwn": "系统盘 WWN", "nic": "第一网口永久地址"}
INVALID = {"", "none", "unknown", "null", "na", "default", "defaultstring", "invalid",
           "notavailable", "notapplicable", "notprovided", "notset", "notpresent", "undefined",
           "systemserialnumber", "serialnumber", "baseboardserialnumber", "boardserialnumber",
           "chassisserialnumber", "oem", "tobefilledbyoem", "tobefilled", "123456789",
           "1234567890", "0123456789", "0123456789abcdef", "noassetinformation", "noserial"}


def read(path):
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except PermissionError:
        return None
    except OSError:
        return ""


def digest(kind, value):
    data = SCHEMA + "\0" + kind + "\0" + value
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def normalize(kind, raw):
    value = " ".join(str(raw or "").strip().upper().split())
    compact = re.sub("[^a-z0-9]", "", value.lower())
    if compact in INVALID or compact.startswith(("tobefilledby","defaultstring")) or "\ufffd" in value or len(set(compact)) < 2:
        return ""
    if kind == "root_wwn":
        value = re.sub(r"^(?:0X|EUI\.|NAA\.|UUID\.)", "", value)
        value = re.sub("[:-]", "", value)
        if not re.fullmatch("[A-F0-9]{16,32}", value) or len(set(value)) < 2:
            return ""
    if kind == "nic":
        value = re.sub("[:-]", "", value)
        if not re.fullmatch("[0-9A-F]{12}", value) or int(value[:2],16) & 3:
            return ""
    if kind.endswith("serial") and len(compact) < 5:
        return ""
    return value


def physical_roots(path, seen=None):
    # Follow partition -> disk and LVM/MD/dm-crypt -> slaves. No device writes.
    if seen is None:
        seen = set()
    path = path.resolve(strict=True)
    if path in seen:
        return set()
    seen.add(path)
    if (path / "partition").exists():
        return physical_roots(path.parent, seen)
    slaves = path / "slaves"
    edges = list(slaves.iterdir()) if slaves.is_dir() else []
    if not edges:
        return {path.name}
    disks = set()
    for edge in edges:
        disks.update(physical_roots(edge, seen))
    return disks


def lsblk_rows(name):
    try:
        run = subprocess.run(
            ["/usr/bin/lsblk", "--json", "--nodeps", "--output", "NAME,TYPE,RM,TRAN,SERIAL,WWN", "--", "/dev/" + name],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=8, check=True,
            env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL":"C"})
        return {row["name"]: row for row in json.loads(run.stdout)["blockdevices"]}
    except (OSError, subprocess.SubprocessError, KeyError, ValueError, TypeError):
        return {}


def root_devices():
    dev = os.stat("/").st_dev
    return physical_roots(SYS / "dev/block" / f"{os.major(dev)}:{os.minor(dev)}")


def choose_wwn(row, disk, notes):
    # Check ALL sources on this one disk. Never treat T10 text as a WWN.
    sources = [row.get("wwn") or ""]
    failed = not row or "wwn" not in row
    for name in ("wwid", "device/wwid"):
        try:
            sources.append((disk / name).read_text(encoding="utf-8", errors="replace").strip())
        except FileNotFoundError:
            continue
        except OSError:
            failed = True
    values = {normalize("root_wwn", v) for v in sources} - {""}
    if len(values) > 1:
        notes.append("同一系统盘的 WWN 来源冲突，不生成候选码。")
        return "", "conflict"
    if values:
        return values.pop(), "valid"
    if failed:
        notes.append("WWN 来源读取失败或权限不足，不自动切换到兼容模式。")
        return "", "read_error"
    raw = [str(v).strip().lower() for v in sources if str(v).strip()]
    if any(not v.startswith("t10.") or not v[4:].strip() for v in raw):
        notes.append("存在异常或不支持的磁盘标识，不自动切换到兼容模式。")
        return "", "invalid"
    if raw:
        notes.append("仅有 T10 标识，不把它当作独立 WWN。")
        return "", "t10_only"
    notes.append("系统盘没有提供 WWN。")
    return "", "absent"


def storage(notes):
    try:
        roots = root_devices()
    except (OSError, RuntimeError):
        notes.append("无法定位 / 的底层磁盘（可能是容器、特殊文件系统或权限不足），未猜测其他磁盘。")
        return []
    if len(roots) != 1:
        notes.append("要求唯一系统盘，不在多个设备间猜测。")
        return []
    name = next(iter(roots))
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", name) or name in (".", ".."):
        notes.append("系统盘名称无效。")
        return []
    b = BLOCK / name
    if (not b.exists() or re.match(r"^(loop|ram|zram|dm-|md\d|nbd|sr\d)", name)
            or "/usb" in str(b.resolve()) or read(b / "removable") != "0"):
        notes.append("系统盘不是可确认的内置设备。")
        return []
    row = lsblk_rows(name).get(name, {})
    if (row.get("type", "disk") != "disk" or row.get("tran") == "usb"
            or str(row.get("rm")).lower() in ("1", "true")):
        notes.append("拒绝可移动、USB 或非磁盘根设备。")
        return []
    if not row:
        notes.append("lsblk 未提供系统盘信息，改读同一设备的 sysfs。")
    serial = next((v for v in (normalize("root_serial", item) for item in (
        row.get("serial"), read(b / "device/serial"), read(b / "serial"))) if v), "")
    wwn, status = choose_wwn(row, b, notes)
    return [(serial, wwn, status)]


def entries(path):
    try:
        return list(path.iterdir())
    except OSError:
        return []


def first_port(notes):
    # BDF and PCI ID are fixed for this IPC. Never enumerate the parent bus,
    # /sys/class/net, other controllers or driver bindings, even on failure.
    slot = SYS / "bus/pci/devices" / FIRST_PCI
    if (read(slot / "vendor") != "0x8086" or read(slot / "device") != "0x157b"
            or (read(slot / "class") or "")[:6] != "0x0200"):
        notes.append("第一网口缺失或型号不符（预期 8086:157b），不尝试其他接口。")
        return ""
    nodes = entries(slot / "net")
    if len(nodes) != 1:
        notes.append("第一网口没有唯一的网络接口，不尝试其他接口。")
        return ""
    port = nodes[0]
    if read(port / "type") != "1" or read(port / "addr_assign_type") != "0":
        notes.append("第一网口未提供内核标记的永久地址。")
        return ""
    mac = normalize("nic", read(port / "address"))
    if not mac:
        notes.append("第一网口地址不可读或未通过校验。")
    return mac


def disk_nic_code(fields, selected_digest, disk_count):
    if (disk_count != 1 or not selected_digest or selected_digest not in fields["nic"]
            or len(fields["root_serial"]) != 1 or len(fields["root_wwn"]) != 1):
        return None
    parts = (fields["root_serial"][0], fields["root_wwn"][0], selected_digest)
    return digest("disk-pci-v1", ":".join(parts))


def identify(fields, nic, count, status):
    if status == "valid":
        code = disk_nic_code(fields, nic, count)
        if code:
            return "standard", STANDARD, code
    if (status in ("absent", "t10_only") and not fields["root_wwn"]
            and count == 1 and len(fields["root_serial"]) == 1
            and nic and fields["nic"] == [nic]):
        parts = (fields["root_serial"][0], nic)
        return "compatible", COMPAT, digest(COMPAT, ":".join(parts))
    return "unavailable", None, None


def collect():
    notes = []
    mac = first_port(notes)
    disks = storage(notes)
    serial, wwn, status = disks[0] if len(disks) == 1 else ("", "", "no_disk")
    fields = {}
    for name, value in (("root_serial", serial), ("root_wwn", wwn), ("nic", mac)):
        fields[name] = [digest(name, value)] if value else []
    if disks and not serial:
        notes.append("系统盘序列号缺失或未通过校验，不生成候选码。")
    nic = fields["nic"][0] if fields["nic"] else None
    mode, profile, code = identify(fields, nic, len(disks), status)
    return dict(schema=SCHEMA, version="1.3", mode=mode, profile=profile, wwn_status=status,
                selected_pci=FIRST_PCI, selected_nic=nic, fields=fields,
                root_count=len(disks), disk_nic_candidate=code, notes=notes,
                utc=datetime.now(timezone.utc).isoformat(timespec="seconds"))


# Offline client: the issuer is NOT included in the customer build.
import base64
import binascii
import hmac
import tempfile
try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:
    raise SystemExit("缺少依赖：请在 Debian 12 离线安装 python3-cryptography。")

CONTEXT = b"GW/NC-EDIT/linux/permanent/disk-pci-v1/v1\x00"


class Problem(Exception):
    pass


# Retain v1 standard database keys and wire format byte-for-byte. The second
# profile has its own request checksum, DB key namespace and signed context.
COMPAT_CONTEXT = b"GW/NC-EDIT/linux/permanent/disk-serial-pci-v1/v2\x00"


def profile_parts(fp):
    if re.fullmatch("[0-9a-f]{64}", fp):
        return "1", bytes.fromhex(fp), CONTEXT
    if re.fullmatch("C:[0-9a-f]{64}", fp):
        return "2", bytes.fromhex(fp[2:]), COMPAT_CONTEXT
    raise Problem("无效的指纹或绑定模式。")


def mode_name(fp):
    return "标准模式" if profile_parts(fp)[0] == "1" else "兼容模式"


def machine_code(fp):
    version, raw, _ = profile_parts(fp)
    chk = hashlib.sha256(("NC-M" + version + ":").encode("ascii") + raw).digest()[:4]
    return "NCM" + version + "-" + base64.b32encode(raw + chk).decode("ascii").rstrip("=")


def parse_machine(text):
    code = "".join(text.split()).upper()
    if not re.fullmatch(r"NCM[12]-[A-Z2-7]{58}", code):
        raise Problem("请复制完整的 NCM1- 或 NCM2- 机器码。")
    try:
        raw = base64.b32decode(code[5:] + "======")
    except binascii.Error:
        raise Problem("机器码格式有误。") from None
    fp = ("C:" if code.startswith("NCM2-") else "") + raw[:32].hex()
    if not hmac.compare_digest(machine_code(fp), code):
        raise Problem("机器码校验失败，请重新复制。")
    return fp


def fingerprint():
    try:
        r = collect()
    except (OSError, ValueError, RuntimeError):
        raise Problem("无法读取系统盘或第一网口。请检查设备和运行账号。") from None
    if not r["disk_nic_candidate"]:
        raise Problem("未取得完整指纹。"+" ".join(r["notes"]))
    profile = (r["mode"], r["profile"])
    if profile == ("standard", STANDARD):
        return r["disk_nic_candidate"]
    if profile == ("compatible", COMPAT):
        return "C:" + r["disk_nic_candidate"]
    raise Problem("未识别的指纹模式。")


def encode_token(raw, version="1"):
    return "NCL" + version + "-" + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def check_token(public, token, fp):
    version, expected, context = profile_parts(fp)
    code = "".join(token.split())
    if not re.fullmatch(r"NCL[12]-[A-Za-z0-9_-]{144}", code):
        raise Problem("请输入完整的 NCL1- 或 NCL2- 永久授权码。")
    if code[3] != version:
        raise Problem("授权模式与本机不一致，当前为" + mode_name(fp) + "。请检查硬盘及 WWN，不自动切换授权。")
    raw = base64.urlsafe_b64decode(code[5:])
    body, sig = raw[:44], raw[44:]
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(sig, context + body)
    except (InvalidSignature, ValueError):
        raise Problem("授权签名无效，请确认签发方及授权码。") from None
    if not hmac.compare_digest(body[12:], expected):
        raise Problem("授权与本机不匹配，请核实第一网口及系统盘。")
    return body[:12].hex().upper()


def root_dir():
    return Path.home() / ".local" / "share"


def user_file():
    return root_dir() / "nc-edit" / "permanent.lic"


def save_bytes(path, data, replace=False):
    # Never truncate an existing key or user file on an interrupted write.
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".nc-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if replace:
            os.replace(tmp, path)
        else:
            try:
                os.link(tmp, path)
            except FileExistsError:
                raise Problem("文件已存在，不覆盖：" + str(path)) from None
            except OSError:
                # USB filesystems may not support hard links. Only public exports
                # use this fallback. Issuer keys and installed licenses do not.
                if path.suffix not in (".lic", ".req", ".pyz"):
                    raise
                with path.open("xb") as out:
                    out.write(data)
                    out.flush()
                    os.fsync(out.fileno())
    finally:
        Path(tmp).unlink(missing_ok=True)


def read_text(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(4097)
    if len(raw)>4096:
        raise Problem("文件过大，请选择正确的申请或授权文件。")
    return raw.decode("utf-8-sig").strip()


def activate(pub, code):
    fp = fingerprint()
    lid = check_token(pub, code, fp)
    save_bytes(user_file(), ("".join(code.split())+"\n").encode("ascii"), replace=True)
    return lid


def verify_installed(pub, current=None):
    try:
        token = read_text(user_file())
    except FileNotFoundError:
        raise Problem("当前用户尚未激活。") from None
    return check_token(pub, token, fingerprint() if current is None else current)


def window(title, subtitle):
    try:
        import tkinter as tk
        from tkinter import ttk, filedialog, messagebox, simpledialog
    except ImportError:
        raise Problem("图形界面需要 python3-tk。也可使用 --help 查看终端命令。") from None
    try:
        root = tk.Tk()
    except tk.TclError:
        raise Problem("未找到桌面会话，请在图形桌面运行或使用 --help。") from None
    root.title("NC EDIT  /  " + title)
    root.configure(bg="#f0f4f9")
    root.minsize(660, 450)
    style=ttk.Style(root)
    style.theme_use("clam")
    root.option_add("*Font", "TkDefaultFont")
    style.configure("TFrame",background="#ffffff")
    style.configure("TLabel",background="#ffffff",foreground="#19344d",padding=(0,4))
    style.configure("TButton",padding=(12,7),background="#edf3fb",foreground="#183551",borderwidth=0)
    style.map("TButton",background=[("active","#dce9f9")])
    style.configure("Accent.TButton",background="#1469bb",foreground="#ffffff")
    style.map("Accent.TButton",background=[("active","#12518f")])
    top=tk.Frame(root,bg="#102f4f")
    top.pack(fill="x")
    tk.Label(top,text="NC EDIT    /    "+title,anchor="w",bg="#102f4f",fg="white",
             font=("Sans",16,"bold")).pack(fill="x",padx=24,pady=(18,2))
    tk.Label(top,text=subtitle,anchor="w",bg="#102f4f",fg="#bcd9f4").pack(fill="x",padx=24,pady=(0,16))
    panel=ttk.Frame(root,padding=20)
    panel.pack(fill="both",expand=True,padx=18,pady=16)
    return root,panel,tk,ttk,filedialog,messagebox,simpledialog


def buttons(parent, ttk, actions):
    row=ttk.Frame(parent)
    row.pack(fill="x",pady=(6,12))
    for i,(name,action) in enumerate(actions):
        ttk.Button(row,text=name,style="Accent.TButton" if i==0 else "TButton",
                   command=action).pack(side="left",padx=(0,9))


def copy_value(root, text):
    if not text.strip():
        raise Problem("没有可复制的内容。")
    root.clipboard_clear()
    root.clipboard_append(text.strip())


def export_text(fd, suffix, code):
    if not code.strip():
        raise Problem("没有可导出的内容。")
    path=fd.asksaveasfilename(defaultextension=suffix,initialfile="NC-Edit"+suffix,
                              title="另存为新文件（请勿覆盖已有文件）")
    if path:
        save_bytes(path,(code.strip()+"\n").encode())


def client_gui(public):
    root,p,tk,ttk,fd,msg,_=window("设备激活  1.3","Debian 12   /   单机永久授权    ·    无需联网")
    status=tk.StringVar()
    machine=tk.StringVar()
    binding=tk.StringVar()
    ttk.Label(p,textvariable=binding,foreground="#19344d").pack(anchor="w")
    ttk.Label(p,textvariable=status,wraplength=610,foreground="#1469bb").pack(anchor="w")
    ttk.Label(p,text="本机机器码   ·   复制给授权管理员").pack(anchor="w",pady=(10,0))
    ttk.Entry(p,textvariable=machine,state="readonly",width=72).pack(fill="x",ipady=5)
    def refresh():
        machine.set("")
        try:
            binding.set("正在读取设备…")
            current=fingerprint()
            binding.set(mode_name(current) + ("  ·  系统盘序列号 + WWN + 第一网口" if not current.startswith("C:") else "  ·  系统盘序列号 + 第一网口，不使用 WWN"))
            machine.set(machine_code(current))
            status.set("已激活  ·  永久授权   /   "+verify_installed(public,current))
        except (OSError,Problem,ValueError) as e:
            if not machine.get():
                binding.set("未取得可用的设备指纹")
            status.set(str(e))
    buttons(p,ttk,[("复制机器码",lambda:copy_value(root,machine.get())),
                   ("导出申请",lambda:export_text(fd,".req",machine.get())),("刷新状态",refresh)])
    ttk.Label(p,text="永久授权码   ·   粘贴管理员发回的 NCL1- 或 NCL2- 授权码").pack(anchor="w")
    box=tk.Text(p,height=4,width=65,wrap="char",font=("Monospace",11),padx=7,pady=7)
    box.pack(fill="x")
    def load():
        path=fd.askopenfilename(title="选择 .lic 授权文件")
        if path:
            code=read_text(path)
            box.delete("1.0","end")
            box.insert("1.0",code)
    def apply():
        lid=activate(public,box.get("1.0","end"))
        box.delete("1.0","end")
        refresh()
        msg.showinfo("激活成功","已为本机当前 Linux 用户保存永久授权。")
    buttons(p,ttk,[("立即激活",apply),("导入授权文件",load),("关闭",root.destroy)])
    ttk.Label(p,text="第一网口 01:00.0  +  系统盘   ·   不使用第二网口",foreground="#63788c").pack(anchor="w")
    root.report_callback_exception=lambda typ,e,tb:msg.showerror("操作未完成",str(e))
    root.after(80,refresh)
    root.mainloop()
    return 0


def client_main(public):
    parser=argparse.ArgumentParser(description="NC EDIT 离线激活；无参数打开图形界面。")
    sub=parser.add_subparsers(dest="action")
    req=sub.add_parser("request",help="显示机器码，可导出申请")
    req.add_argument("--out",type=Path)
    act=sub.add_parser("activate",help="粘贴授权码或通过 --file 导入")
    act.add_argument("--file",type=Path)
    sub.add_parser("check",help="读取当前设备并验证本机授权")
    a=parser.parse_args()
    if not a.action:
        return client_gui(public)
    if a.action=="request":
        current=fingerprint()
        print("绑定模式："+mode_name(current),file=sys.stderr)
        code=machine_code(current)
        if a.out:
            save_bytes(a.out,(code+"\n").encode())
        print(code)
    elif a.action=="activate":
        code=read_text(a.file) if a.file else input("请粘贴授权码：")
        print("永久授权已保存：",activate(public,code))
    else:
        current=fingerprint()
        print("本机永久授权有效：",verify_installed(public,current),mode_name(current))
    return 0


def run_linux(action):
    if sys.platform!="linux":
        print("此程序仅支持 Linux。",file=sys.stderr)
        return 2
    try:
        return action()
    except (Problem, OSError, ValueError, EOFError) as e:
        print("操作未完成："+str(e),file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


# === SIGNING STATION ONLY ===
import getpass
import py_compile
import sqlite3
import secrets
import zipfile
import io
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser


# The Linux client template ends above. Windows is a separate namespace;
# preserve the existing Linux keys, database rows and generated client bytes.
_linux_profile_parts = profile_parts
_linux_parse_machine = parse_machine
_linux_check_token = check_token
WIN_CONTEXT = b"GW/NC-EDIT/windows/permanent/uuid-disk/v1\x00"


def profile_parts(fp):
    if re.fullmatch(r"W:[0-9a-f]{64}", fp):
        return "3", bytes.fromhex(fp[2:]), WIN_CONTEXT
    return _linux_profile_parts(fp)


def mode_name(fp):
    return {"1": "Linux 标准", "2": "Linux 兼容", "3": "Windows"}[profile_parts(fp)[0]]


def parse_machine(text):
    code = "".join(text.split()).upper()
    if not code.startswith("NCM3-"):
        if not code.startswith(("NCM1-", "NCM2-")):
            raise Problem("请复制完整的 NCM1-、NCM2- 或 NCM3- 机器码。")
        return _linux_parse_machine(code)
    if not re.fullmatch(r"NCM3-[A-Z2-7]{58}", code):
        raise Problem("Windows 机器码格式有误。")
    raw = base64.b32decode(code[5:] + "======")
    fp = "W:" + raw[:32].hex()
    if not hmac.compare_digest(code, machine_code(fp)):
        raise Problem("Windows 机器码校验失败，请重新复制。")
    return fp


def check_token(public, token, fp):
    if not fp.startswith("W:"):
        return _linux_check_token(public, token, fp)
    _, expected, context = profile_parts(fp)
    code = "".join(token.split())
    if not re.fullmatch(r"NCL3-[A-Za-z0-9_-]{144}", code):
        raise Problem("Windows 授权码格式不正确。")
    raw = base64.urlsafe_b64decode(code[5:])
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(raw[44:], context + raw[:44])
    except (ValueError, InvalidSignature):
        raise Problem("Windows 授权签名验证失败。") from None
    if not hmac.compare_digest(raw[12:44], expected):
        raise Problem("Windows 授权与申请机器码不匹配。")
    return raw[:12].hex().upper()



def station():
    # Never keep credentials in the unpacked EXE or on a removable drive.
    local = os.environ.get("LOCALAPPDATA")
    directory = Path(local) if local else Path.home() / "AppData" / "Local"
    if not directory.is_absolute():
        raise Problem("无法确定 Windows 用户数据目录。")
    return directory / "GWEIKE" / "NC-Edit-Issuer"


def write_new(path, data):
    # On Windows os.rename never overwrites an existing destination; works
    # for FAT/exFAT and does not need a hard link or admin privileges.
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".gw-")
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.rename(tmp, path)
        except FileExistsError:
            raise Problem("文件已存在，不覆盖：" + str(path)) from None
    finally:
        Path(tmp).unlink(missing_ok=True)


def client_template():
    if sys.version_info[:2] != (3,11) or sys.implementation.name != "cpython":
        raise Problem("请使用 Windows 管理器 EXE 或 CPython 3.11 生成 Debian 12 客户端。")
    if getattr(sys,"frozen",False):
        raw=Path(__file__).with_name("linux-client.tpl").read_bytes()
    else:
        raw=Path(__file__).read_bytes().partition(b"# === SIGNING STATION ONLY ===")[0]
    raw=raw.replace(b"\r\n",b"\n")
    if hashlib.sha256(raw).hexdigest() != "619cb234766e20dd8c0765a82eaa83954169fe568e254085e2e509b36a92295d":
        raise Problem("Debian 客户端模板不完整，已停止生成。请使用原版管理端。")
    return raw.decode("utf-8")


def key_path():
    return station() / "issuer.pem"


def pubkey(key):
    return key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def key_id(public):
    return hashlib.sha256(public).hexdigest()[:16]


def initialize(password):
    if len(password)<12:
        raise Problem("请使用至少 12 个字符的强口令。")
    directory=station()
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    if key_path().exists() or (directory/"licenses.db").exists():
        raise Problem("已有私钥或签发记录。请使用原私钥，不要重新初始化。")
    private=Ed25519PrivateKey.generate()
    pem=private.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,
                              ser.BestAvailableEncryption(password.encode("utf-8")))
    write_new(key_path(),pem)
    return key_id(pubkey(private))


def unlock(password):
    try:
        raw=key_path().read_bytes()
    except FileNotFoundError:
        raise Problem("请先初始化签发密钥，已有客户时请恢复原密钥。") from None
    try:
        key=ser.load_pem_private_key(raw,password=password.encode("utf-8"))
    except (TypeError,ValueError):
        raise Problem("口令错误或私钥文件不可用。") from None
    if not isinstance(key,Ed25519PrivateKey):
        raise Problem("签发密钥类型不匹配。")
    return key


RUNTIME_HASH = "eb525f355d51a24e130ebc55d0d455e962c1a3612e80784a44a1d3a20ac66ca6"
OFFLINE_PREAMBLE = r'''# Air-gapped Debian runtime. The two entry points use the same verified bundle.
def _nc_start():
    import sys, os, io, tempfile, zipfile, hashlib, atexit
    from pathlib import Path
    if sys.platform != "linux":
        print("客户程序只支持 Debian 12 Linux。", file=sys.stderr)
        raise SystemExit(2)
    if (sys.version_info[:2] != (3, 11) or sys.implementation.name != "cpython"
            or os.uname().machine != "x86_64"):
        raise SystemExit("需要 Debian 12 amd64 和系统 /usr/bin/python3 (CPython 3.11)。")
    try:
        with zipfile.ZipFile(sys.argv[0]) as archive:
            payload = archive.read("runtime.zip")
        if hashlib.sha256(payload).hexdigest() != "eb525f355d51a24e130ebc55d0d455e962c1a3612e80784a44a1d3a20ac66ca6":
            raise SystemExit("运行包校验不匹配，请从可信原件重新复制。")
        cache = Path.home() / ".cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        temp = tempfile.TemporaryDirectory(prefix="nc-edit-", dir=cache, ignore_cleanup_errors=True)
        atexit.register(temp.cleanup)
        with zipfile.ZipFile(io.BytesIO(payload)) as deps:
            deps.extractall(temp.name)
        sys.path.insert(0, temp.name)
        import cryptography, _cffi_backend
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.bindings import _rust
        for module in (cryptography, _cffi_backend, _rust):
            if not Path(module.__file__).resolve().is_relative_to(Path(temp.name).resolve()):
                raise SystemExit("未从离线包载入依赖，请用 /usr/bin/python3 -I -B 启动。")
        if sys.argv[1:] == ["--doctor"]:
            public = Ed25519PublicKey.from_public_bytes(bytes.fromhex("87a8f57c87ffbdcb00234c1092e2328e27a6bd85a4a790f181bbc55a50471cb5"))
            public.verify(bytes.fromhex("7fbb842025105f66fb377c8aee7658af836b8422b2507532c65aeb759eb75c8ea99c978cbb535cfc8a523c44d5b196fca2e6b247d166ec6b36e4fc4245c3560a"), b"NC runtime self-test 1.2")
            print("离线验签自检通过 / cryptography " + cryptography.__version__)
            return True
    except (ImportError, OSError, KeyError, zipfile.BadZipFile, ValueError) as e:
        raise SystemExit("离线依赖载入失败，请检查系统架构、用户缓存权限和磁盘空间：" + str(e)) from None
    if len(sys.argv)==1:
        gui = False
        if os.environ.get("DISPLAY"):
            try:
                import tkinter as tk
                probe = tk.Tk()
                probe.withdraw()
                probe.destroy()
                gui = True
            except (ImportError, RuntimeError):
                pass
            except tk.TclError:
                pass
        if not gui:
            print("当前无可用图形界面，改为显示机器码。可在同一命令后加 activate 粘贴授权，或加 check 验证。", file=sys.stderr)
            sys.argv.append("request")
    return False


if __name__ == "__main__":
    if _nc_start():
        raise SystemExit(0)
'''


def client_runtime():
    data = Path(__file__).with_name("runtime.zip").read_bytes()
    if hashlib.sha256(data).hexdigest() != RUNTIME_HASH:
        raise Problem("离线运行库损坏，请重新解压管理端。")
    return data


def build(public, output):
    # Only the verification half and a pinned public key enter the client.
    head=OFFLINE_PREAMBLE + "\n" + client_template()
    if Path(output).suffix.lower() != ".pyz":
        raise Problem("客户程序必须使用 .pyz 扩展名。")
    if len(public)!=32:
        raise Problem("客户端模板或公钥异常。")
    head+="\nPUBLIC_KEY="+repr(public)+"\n"
    head+="if __name__=='__main__':\n    sys.exit(run_linux(lambda:client_main(PUBLIC_KEY)))\n"
    with tempfile.TemporaryDirectory() as wd:
        src=Path(wd)/"__main__.py"
        src.write_bytes(head.encode())
        compiled=py_compile.compile(str(src),cfile=str(src)+"c",dfile="nc_activate",
                     doraise=True,invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w",compression=zipfile.ZIP_DEFLATED) as z:
            z.write(compiled,"__main__.pyc")
            z.writestr("runtime.zip",client_runtime(),compress_type=zipfile.ZIP_STORED)
        write_new(output,buf.getvalue())


def issue(key, request, customer, device):
    fp=parse_machine(request)
    customer,device=customer.strip(),device.strip()
    if not customer or not device or any(len(v)>96 or not v.isprintable() for v in (customer,device)):
        raise Problem("请填写客户和设备编号（每项 1 至 96 个可打印字符）。")
    public=pubkey(key)
    with closing(sqlite3.connect(station()/"licenses.db",timeout=4)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS issued (
            fp TEXT PRIMARY KEY, license_id TEXT UNIQUE NOT NULL,
            customer TEXT NOT NULL, device TEXT NOT NULL, utc TEXT NOT NULL,
            code TEXT NOT NULL, issuer TEXT NOT NULL)""")
        row=db.execute("SELECT code,issuer,customer,device FROM issued WHERE fp=?",(fp,)).fetchone()
        if row:
            code,kid,c,d=row
            if kid!=key_id(public) or (customer,device)!=(c,d):
                raise Problem("该机器码已登记，请核对原客户、设备编号及密钥。")
            check_token(public,code,fp)
            return code,True
        lid=secrets.token_bytes(12)
        version, raw, context=profile_parts(fp)
        body=lid+raw
        code=encode_token(body+key.sign(context+body),version)
        number=check_token(public,code,fp)
        db.execute("INSERT INTO issued VALUES (?,?,?,?,?,?,?)",
                   (fp,number,customer,device,datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    code,key_id(public)))
        return code,False


def history():
    path=station()/"licenses.db"
    if not path.is_file():
        return []
    with closing(sqlite3.connect(path)) as db:
        rows=db.execute("SELECT utc,customer,device,fp,license_id,issuer FROM issued ORDER BY rowid DESC")
        return [(utc,customer,device,mode_name(fp),lid,kid) for utc,customer,device,fp,lid,kid in rows]


def self_test():
    # Ephemeral fixtures only; no real key or activation state is created.
    fp=digest("disk-pci-v1",":".join((digest("root_serial","SYNTH-SSD-42"),
        digest("root_wwn","5000C50012345678"),digest("nic","001122334455"))))
    key=Ed25519PrivateKey.generate()
    pub=pubkey(key)
    body=secrets.token_bytes(12)+bytes.fromhex(fp)
    token=encode_token(body+key.sign(CONTEXT+body))
    def rejects(fn,*args):
        try:
            fn(*args)
        except Problem:
            return True
        return False
    checks=[fp=="b26bafd6c326b8ddf1df5b381f7d3198dae8be4e6560ef64fd0bba3126b25e8c",
            parse_machine(machine_code(fp))==fp,
            check_token(pub,token,fp)==body[:12].hex().upper(),
            rejects(check_token,pub,token,"0"*64),rejects(check_token,pub,token[:-1],fp),
            rejects(check_token,pub,token[:-1]+("B" if token[-1]=="A" else "A"),fp),
            rejects(check_token,pubkey(Ed25519PrivateKey.generate()),token,fp),
            rejects(parse_machine,fp[:16])]
    # Equal test digests exercise the separation independent of the hash inputs.
    compat = "C:" + fp
    dual = encode_token(body + key.sign(COMPAT_CONTEXT + body), "2")
    checks.extend([parse_machine(machine_code(compat)) == compat,
                   check_token(pub,dual,compat)==body[:12].hex().upper(),
                   rejects(check_token,pub,dual,fp), rejects(check_token,pub,token,compat),
                   rejects(check_token,pub,"NCL1-"+dual[5:],fp),
                   rejects(check_token,pub,"NCL2-"+token[5:],compat)])
    import runpy
    with tempfile.TemporaryDirectory() as wd:
        target=Path(wd)/"NC-Activate.pyz"
        build(pub,target)
        client=runpy.run_path(str(target), run_name="offline_test")
        checks.extend([client["PUBLIC_KEY"] == pub, "issue" not in client,
                       client["check_token"](pub,token,fp) == body[:12].hex().upper(),
                       client["machine_code"](fp) == machine_code(fp),
                       client["machine_code"](compat) == machine_code(compat),
                       client["check_token"](pub,dual,compat) == body[:12].hex().upper()])
    win = "W:" + fp
    win_code = encode_token(body + key.sign(WIN_CONTEXT + body), "3")
    checks.extend([parse_machine(machine_code(win)) == win,
                   check_token(pub,win_code,win) == body[:12].hex().upper(),
                   rejects(check_token,pub,win_code,fp),
                   rejects(check_token,pub,"NCL3-"+token[5:],win),
                   rejects(check_token,pub,"NCL1-"+win_code[5:],fp),
                   rejects(check_token,pub,win_code,"W:"+"0"*64)])
    if sys.stdout is not None:
        print("SELF-TEST: %d/%d | Windows + Debian 12" % (sum(checks),len(checks)))
    return 0 if all(checks) else 1


def issuer_gui():
    import ctypes
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except (OSError, AttributeError):
        pass
    root,p,tk,ttk,fd,msg,prompt=window("永久授权管理器","Windows 签发端    /    Windows + Debian 12    ·    永久离线授权")
    root.title("NC EDIT  |  永久授权管理器   1.4  ·  Windows / Linux 离线授权")
    from tkinter import font
    font.nametofont("TkDefaultFont").configure(family="Microsoft YaHei UI",size=10)
    style=ttk.Style(root)
    style.configure("Treeview",rowheight=30)
    style.configure("TEntry",padding=(6,4))
    style.configure("TButton",font=("Microsoft YaHei UI",10))
    style.configure("TLabel",font=("Microsoft YaHei UI",10))
    style.configure("Accent.TButton",font=("Microsoft YaHei UI",10,"bold"))
    root.resizable(True,True)
    status=tk.StringVar(value="签发密钥已存在" if key_path().exists() else "首次使用请初始化密钥；已有签发环境请勿重新初始化。")
    ttk.Label(p,textvariable=status,foreground="#1469bb",wraplength=650).pack(anchor="w")

    def password():
        return prompt.askstring("签发私钥","请输入签发口令：",show="*",parent=root)

    def init():
        if key_path().exists():
            raise Problem("密钥已存在，无需再次初始化。")
        pw=password()
        if not pw:
            return
        if pw!=prompt.askstring("确认签发口令","再次输入（至少 12 个字符）：",show="*",parent=root):
            raise Problem("两次口令不一致。")
        kid=initialize(pw)
        status.set("签发密钥："+kid)
        msg.showinfo("初始化成功","请保管好口令并离线备份以下目录：\n"+str(station()))

    def make():
        if sys.version_info[:2]!=(3,11):
            raise Problem("请使用 Windows 版 EXE 生成 Debian 客户程序。")
        path=fd.asksaveasfilename(initialfile="NC-Activate.pyz",defaultextension=".pyz",title="生成 Debian 12 客户端（请使用新文件名）",filetypes=[("Debian 12 客户端","*.pyz")])
        if not path:
            return
        pw=password()
        if not pw:
            return
        pub=pubkey(unlock(pw))
        build(pub,path)
        status.set("已生成 V1.3 双模式 Debian 12 客户程序    /    公钥编号："+key_id(pub))
        msg.showinfo("生成成功","只发送以下文件给客户：\n"+str(path)+"\n\n客户在 Debian 12 amd64 运行：\n/usr/bin/python3 -I -B "+Path(path).name+"\n\n已内置验签库。不要发送管理器、私钥或口令。")

    def view():
        rows=history()
        panel=tk.Toplevel(root)
        panel.title("签发记录  ·  "+str(len(rows)))
        view=ttk.Treeview(panel,columns=("时间 UTC","客户","设备","绑定模式","授权编号","签发密钥"),show="headings")
        for name,width in zip(view["columns"],(208,144,120,100,235,164)):
            view.heading(name,text=name)
            view.column(name,width=width)
        for row in rows:
            view.insert("","end",values=row)
        bar=ttk.Scrollbar(panel,command=view.yview)
        view.configure(yscrollcommand=bar.set)
        bar.pack(side="right",fill="y")
        view.pack(fill="both",expand=True)

    def open_folder():
        if not key_path().is_file():
            raise Problem("请先初始化密钥。")
        os.startfile(str(station()))
    buttons(p,ttk,[("生成 Linux 客户端",make),("初始化密钥",init),("签发记录",view),("备份目录",open_folder)])
    form=ttk.Frame(p)
    form.pack(fill="x")
    customer,device,request,result=(tk.StringVar() for _ in range(4))
    for idx,(label,v) in enumerate([("客户名称",customer),("设备编号",device)]):
        form.columnconfigure(idx,weight=1)
        ttk.Label(form,text=label).grid(row=0,column=idx,sticky="w")
        ttk.Entry(form,textvariable=v).grid(row=1,column=idx,padx=(0,8),ipady=5,sticky="ew")
    hint=tk.StringVar(value="客户机器码    /    NCM3- Windows  ·  NCM1/2- Linux")
    ttk.Label(p,textvariable=hint,foreground="#1469bb").pack(anchor="w",pady=(10,0))
    ttk.Entry(p,width=74,textvariable=request,font=("Consolas",11)).pack(fill="x",ipady=4)
    def load():
        name=fd.askopenfilename(title="读取 .req 申请")
        if name:
            request.set(read_text(name))
    def sign():
        selected=parse_machine(request.get())
        if not customer.get().strip() or not device.get().strip():
            raise Problem("请填写客户名称与设备编号。")
        if selected.startswith("C:") and not msg.askyesno("确认兼容模式",
                "该设备未提供可用的独立 WWN。仅绑定系统盘序列号和第一网口。\n请确认这不是原标准设备的临时读取异常，是否继续？",parent=root):
            return
        pw=password()
        if not pw:
            return
        code,old=issue(unlock(pw),request.get(),customer.get(),device.get())
        result.set(code)
        status.set(mode_name(selected)+"  ·  "+("已取回原授权码。" if old else "已签发永久授权，可复制或导出 .lic。"))
    def clear(*_):
        result.set("")
        if not request.get().strip():
            hint.set("客户机器码    /    NCM3- Windows  ·  NCM1/2- Linux")
            return
        try:
            selected=parse_machine(request.get())
            hint.set("客户机器码    /    "+mode_name(selected)+("：主机 UUID + 系统盘" if selected.startswith("W:") else "：序列号 + 第一网口" if selected.startswith("C:") else "：序列号 + WWN + 第一网口"))
        except Problem:
            hint.set("客户机器码    /    请输入完整有效的机器码")
    for var in (customer,device,request):
        var.trace_add("write",clear)
    def paste():
        try:
            value=root.clipboard_get()
        except tk.TclError:
            raise Problem("剪贴板中没有机器码。") from None
        parse_machine(value)
        request.set("".join(value.split()).upper())
    buttons(p,ttk,[("签发永久授权",sign),("粘贴机器码",paste),("导入申请文件",load)])
    ttk.Label(p,text="客户授权码  /  NCL3- Windows  ·  NCL1/2- Linux").pack(anchor="w")
    ttk.Label(p,textvariable=result,wraplength=610,background="#eff5fc",padding=10,
              font=("Consolas",11)).pack(fill="x")
    def export_license():
        if not result.get():
            raise Problem("请先签发授权。")
        path=fd.asksaveasfilename(title="另存为授权文件",initialfile="NC-Edit.lic",
                    defaultextension=".lic",filetypes=[("永久授权文件","*.lic")])
        if path:
            write_new(path,(result.get()+"\n").encode("ascii"))
            status.set("已导出授权文件："+Path(path).name)
    def copy_license():
        copy_value(root,result.get())
        status.set("授权码已复制，可直接发给客户。")
    buttons(p,ttk,[("复制授权码",copy_license),("导出授权文件",export_license)])
    ttk.Label(p,text="Windows 只需发送授权码或 .lic。私钥、口令和管理器仅限内部使用。",
              foreground="#52677e",wraplength=630).pack(anchor="w")
    root.report_callback_exception=lambda typ,e,tb:msg.showerror("操作未完成",str(e))
    root.mainloop()
    return 0


def secret():
    if not sys.stdin.isatty():
        raise Problem("请在交互终端输入口令，不要将口令写入命令行。")
    return getpass.getpass("签发口令：")


def manager():
    parser=argparse.ArgumentParser(description="NC EDIT · Windows 签发管理器 / Windows 和 Debian 12 永久离线客户端")
    sub=parser.add_subparsers(dest="action")
    sub.add_parser("init",help="首次初始化加密私钥")
    make=sub.add_parser("build",help="生成仅含验证公钥的客户程序")
    make.add_argument("--out",type=Path,default=Path("NC-Activate.pyz"))
    sub.add_parser("history",help="查看签发记录")
    sign=sub.add_parser("issue",help="签发或取回已发永久授权")
    sign.add_argument("--customer",required=True)
    sign.add_argument("--device",required=True)
    sign.add_argument("--file",type=Path)
    sign.add_argument("--out",type=Path)
    args=parser.parse_args()
    if not args.action:
        return issuer_gui()
    if args.action=="init":
        pw=secret()
        if pw!=getpass.getpass("确认口令："):
            raise Problem("两次口令不一致。")
        print("公钥编号：",initialize(pw))
        print("请离线备份：",station())
    elif args.action=="build":
        if sys.version_info[:2]!=(3,11):
            raise Problem("请用 Python 3.11 构建。")
        build(pubkey(unlock(secret())),args.out)
        print("客户程序：",args.out)
    elif args.action=="issue":
        req=read_text(args.file) if args.file else input("请粘贴机器码：")
        selected=parse_machine(req)
        print("签发模式："+mode_name(selected),file=sys.stderr)
        if selected.startswith("C:") and input("兼容模式不绑定 WWN，确认签发？[y/N] ").strip().lower()!="y":
            raise Problem("已取消签发。")
        code,old=issue(unlock(secret()),req,args.customer,args.device)
        if args.out:
            write_new(args.out,(code+"\n").encode())
        print("已签发过，取回原授权码：" if old else "签发成功：",file=sys.stderr)
        print(code)
    else:
        for row in history():
            print(" | ".join(row))
    return 0


def run_windows():
    if sys.platform != "win32":
        print("此签发工具只在 Windows 运行；请给 Debian 12 客户发 NC-Activate.pyz。", file=sys.stderr)
        return 2
    try:
        if sys.argv[1:]==["--self-test"]:
            return self_test()
        if getattr(sys,"frozen",False) and len(sys.argv)>1:
            raise Problem("请双击 EXE 使用图形界面。")
        return manager()
    except (Problem,OSError,ValueError,EOFError,sqlite3.Error,py_compile.PyCompileError) as e:
        if sys.stderr is not None:
            print("操作未完成："+str(e),file=sys.stderr)
        elif sys.argv[1:]!=["--self-test"]:
            from tkinter import messagebox
            messagebox.showerror("NC EDIT",str(e))
        return 1
    except KeyboardInterrupt:
        return 130


if __name__=="__main__":
    sys.exit(run_windows())
