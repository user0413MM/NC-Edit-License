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


