from __future__ import annotations

import argparse
import datetime as dt
import getpass
import hashlib
import ipaddress
import logging
import re
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import paramiko
import yaml

BASE = Path(__file__).resolve().parent
LOG = logging.getLogger("fw_update")

ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
PORT_RE = re.compile(r"^(\d{1,5})(?::(\d{1,5}))?$")
TAG_RE = re.compile(r'--comment "?fwauto:([A-Za-z0-9_-]+):([0-9a-f]{8})"?')
ACTIONS = {"drop": "DROP", "accept": "ACCEPT", "reject": "REJECT"}
PROTOS = {"tcp", "udp", "icmp", "all"}
ANY = ipaddress.ip_network("0.0.0.0/0")
DETAILS: dict = {}  # resumen del diff por firewall, para las alertas
BACKUPS: dict = {}  # respaldo previo por firewall, para el rollback global tras pyATS
EMPTY_FILTER = "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"


@dataclass(frozen=True)
class Rule:
    id: str
    firewalls: tuple
    action: str
    src: ipaddress.IPv4Network
    dst: ipaddress.IPv4Network
    proto: str
    dport: str | None
    comment: str
    expires: dt.date | None

    @property
    def key(self) -> str:
        return f"{self.action}|{self.src}|{self.dst}|{self.proto}|{self.dport or '-'}"

    @property
    def digest(self) -> str:
        return hashlib.sha1(self.key.encode()).hexdigest()[:8]

    @property
    def tag(self) -> str:
        # Se guarda en el comentario de iptables: permite identificar y comparar reglas.
        return f"fwauto:{self.id}:{self.digest}"

    def describe(self) -> str:
        port = f" dport {self.dport}" if self.dport else ""
        return f"{self.id}: {self.action} src={self.src} dst={self.dst} proto={self.proto}{port}"

    def iptables_line(self, chain: str) -> str:
        parts = [f"-A {chain}"]
        if self.src != ANY:
            parts.append(f"-s {self.src}")
        if self.dst != ANY:
            parts.append(f"-d {self.dst}")
        if self.proto != "all":
            parts.append(f"-p {self.proto}")
            if self.dport:
                parts.append(f"-m {self.proto} --dport {self.dport}")
        parts.append(f'-m comment --comment "{self.tag}"')
        parts.append(f"-j {ACTIONS[self.action]}")
        return " ".join(parts)



# Carga y validación
def load_yaml(path: Path):
    try:
        with open(path, encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except FileNotFoundError:
        sys.exit(f"No existe el archivo: {path}")
    except yaml.YAMLError as exc:
        sys.exit(f"YAML inválido en {path}: {exc}")


def to_net(value, label: str, errors: list, default=ANY):
    if value in (None, "", "any"):
        return default
    try:
        net = ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        errors.append(f"{label}: dirección/red inválida '{value}'")
        return None
    if net.version != 4:
        errors.append(f"{label}: solo se admite IPv4 ('{value}')")
        return None
    return net


def load_whitelist(raw) -> tuple[list, list]:
    errors, nets = [], []
    entries = (raw or {}).get("protected", []) if isinstance(raw, dict) else []
    for entry in entries:
        net = to_net(entry, "whitelist", errors, default=None)
        if net is not None:
            nets.append(net)
    return nets, errors


def covers(a: Rule, b: Rule) -> bool:
    """True si la regla 'a' (anterior) coincide con todo el tráfico de 'b' (posterior)."""
    return (
        b.src.subnet_of(a.src)
        and b.dst.subnet_of(a.dst)
        and (a.proto == "all" or a.proto == b.proto)
        and (a.dport is None or a.dport == b.dport)
    )


def parse_rules(raw, whitelist, fw_names, today):
    """Devuelve (reglas_activas, reglas_caducadas, errores, avisos)."""
    errors, warnings, active, expired, seen = [], [], [], [], set()
    if not isinstance(raw, list):
        return [], [], ["rules.yml debe contener una lista de reglas"], []

    for idx, item in enumerate(raw, 1):
        label = f"regla #{idx}"
        if not isinstance(item, dict):
            errors.append(f"{label}: debe ser un diccionario")
            continue

        rid = str(item.get("id", "")).strip()
        label = f"regla '{rid or idx}'"
        if not ID_RE.match(rid):
            errors.append(f"{label}: 'id' obligatorio (letras, números, - y _; máx. 40)")
        elif rid in seen:
            errors.append(f"{label}: id duplicado")
        seen.add(rid)

        # firewall(s) destino
        fw = item.get("firewall", "all")
        fws = list(fw_names) if fw == "all" else ([fw] if isinstance(fw, str) else list(fw or []))
        unknown = [f for f in fws if f not in fw_names]
        if not fws or unknown:
            errors.append(f"{label}: firewall desconocido o vacío {unknown or fws}")

        action = str(item.get("action", "")).lower()
        if action not in ACTIONS:
            errors.append(f"{label}: action debe ser {sorted(ACTIONS)}")

        proto = str(item.get("proto", "all")).lower()
        if proto not in PROTOS:
            errors.append(f"{label}: proto debe ser {sorted(PROTOS)}")

        src = to_net(item.get("src"), f"{label} src", errors)
        dst = to_net(item.get("dst"), f"{label} dst", errors)

        dport = item.get("dport")
        if dport is not None:
            dport = str(dport)
            m = PORT_RE.match(dport)
            lo = int(m.group(1)) if m else 0
            hi = int(m.group(2)) if m and m.group(2) else lo
            if not m or not (1 <= lo <= hi <= 65535):
                errors.append(f"{label}: dport inválido '{dport}' (use 80 o 8000:8100)")
            elif proto not in ("tcp", "udp"):
                errors.append(f"{label}: dport solo es válido con proto tcp/udp")

        comment = str(item.get("comment", "")).replace('"', "'")[:120]

        exp = item.get("expires")
        if isinstance(exp, str):
            try:
                exp = dt.date.fromisoformat(exp)
            except ValueError:
                errors.append(f"{label}: expires debe tener formato AAAA-MM-DD")
                exp = None
        elif isinstance(exp, dt.datetime):
            exp = exp.date()
        elif exp is not None and not isinstance(exp, dt.date):
            errors.append(f"{label}: expires inválido")
            exp = None

        if src is None or dst is None or action not in ACTIONS or proto not in PROTOS:
            continue

        # Protección: nunca bloquear orígenes de la lista blanca
        if action in ("drop", "reject"):
            for prot in whitelist:
                if src.subnet_of(prot):
                    errors.append(f"{label}: el origen {src} está en la lista blanca ({prot})")
                elif src.overlaps(prot):
                    warnings.append(f"{label}: el origen {src} también abarca la dirección protegida {prot}")
            if src == ANY and dst == ANY and proto == "all":
                errors.append(f"{label}: bloquear todo el tráfico no está permitido")

        if errors and any(label in e for e in errors):
            continue

        rule = Rule(rid, tuple(fws), action, src, dst, proto, dport, comment, exp)
        (expired if exp and exp < today else active).append(rule)

    # Avisos de orden / redundancia
    for i, later in enumerate(active):
        for earlier in active[:i]:
            if set(earlier.firewalls) & set(later.firewalls) and covers(earlier, later):
                kind = "anula" if earlier.action != later.action else "hace redundante"
                warnings.append(f"'{earlier.id}' (anterior) {kind} a '{later.id}': revisa el orden")

    return active, expired, errors, warnings



# Conexión SSH
class Firewall:
    def __init__(self, name: str, cfg: dict, trust_new: bool = False):
        self.name = name
        self.host = cfg["host"]
        self.port = int(cfg.get("port", 22))
        self.user = cfg.get("user", "automation")
        self.key = str(Path(cfg.get("key", "~/.ssh/fwlab")).expanduser())
        self.chain = cfg.get("chain", "AUTOFW")
        self.checks = cfg.get("checks", []) or []
        self.trust_new = trust_new
        self.client = None

    def connect(self):
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        policy = paramiko.AutoAddPolicy() if self.trust_new else paramiko.RejectPolicy()
        client.set_missing_host_key_policy(policy)
        client.connect(
            self.host, port=self.port, username=self.user, key_filename=self.key,
            timeout=10, banner_timeout=10, auth_timeout=10,
            look_for_keys=False, allow_agent=True,
        )
        self.client = client

    def close(self):
        if self.client:
            self.client.close()
            self.client = None

    def run(self, cmd: str, stdin: str | None = None, timeout: int = 30):
        sin, sout, serr = self.client.exec_command(cmd, timeout=timeout)
        if stdin is not None:
            sin.write(stdin)
            sin.flush()
            sin.channel.shutdown_write()
        out = sout.read().decode(errors="replace")
        err = serr.read().decode(errors="replace")
        return sout.channel.recv_exit_status(), out, err

    def sudo(self, args: str, stdin: str | None = None):
        return self.run(f"sudo -n {args}", stdin)


# Estado y diferencias
def read_chain(fw: Firewall):
    """Devuelve (existe, gestionadas[(id, hash)], no_gestionadas[str])."""
    # Se lista toda la tabla filter: así no se depende del mensaje de error de iptables
    # cuando la cadena todavía no existe.
    rc, out, err = fw.sudo("iptables -S")
    if rc != 0:
        raise RuntimeError(f"No se pudo leer {fw.chain}: {err.strip() or out.strip()}")
    if f"-N {fw.chain}" not in out.splitlines():
        return False, [], []
    managed, unmanaged = [], []
    for line in out.splitlines():
        if not line.startswith(f"-A {fw.chain} "):
            continue
        m = TAG_RE.search(line)
        (managed.append((m.group(1), m.group(2))) if m else unmanaged.append(line))
    return True, managed, unmanaged


def compute_diff(current, rules):
    cur, des = dict(current), {r.id: r for r in rules}
    added = [r for r in rules if r.id not in cur]
    removed = [i for i, _ in current if i not in des]
    changed = [r for r in rules if r.id in cur and cur[r.id] != r.digest]
    common_cur = [i for i, _ in current if i in des]
    common_des = [r.id for r in rules if r.id in cur]
    reordered = common_cur != common_des and not (added or removed or changed)
    return added, removed, changed, reordered


def build_restore(chain: str, rules, hook: bool) -> str:
    lines = ["*filter", f":{chain} - [0:0]", f"-F {chain}"]
    if hook:
        lines.append(f"-I FORWARD 1 -j {chain}")
    lines += [r.iptables_line(chain) for r in rules]
    lines.append("COMMIT")
    return "\n".join(lines) + "\n"


def run_checks(fw: Firewall) -> dict:
    return {c: fw.run(c, timeout=15)[0] == 0 for c in fw.checks}


# --------------------------------------------------------------------------- #
# Despliegue en un firewall
# --------------------------------------------------------------------------- #
def rollback(fw: Firewall, backup_text: str, backup_path: Path) -> bool:
    LOG.warning("[%s] ROLLBACK: restaurando %s", fw.name, backup_path.name)
    try:
        if fw.client is None or not fw.client.get_transport().is_active():
            fw.connect()
        rc, _, err = fw.sudo("iptables-restore", backup_text)
        if rc != 0:
            LOG.error("[%s] el rollback falló: %s", fw.name, err.strip())
            return False
        LOG.info("[%s] rollback completado", fw.name)
        return True
    except Exception as exc:  # noqa: BLE001
        LOG.error("[%s] el rollback falló: %s", fw.name, exc)
        return False


def deploy(fw: Firewall, rules, dry_run: bool, persist: bool) -> str:
    fw.connect()
    try:
        exists, current, unmanaged = read_chain(fw)
        hooked = fw.sudo(f"iptables -C FORWARD -j {fw.chain}")[0] == 0

        if not exists:
            LOG.warning("[%s] la cadena %s no existe: se creará", fw.name, fw.chain)
        if exists and not hooked or not exists:
            LOG.warning("[%s] %s no está enganchada a FORWARD: se enganchará", fw.name, fw.chain)

        added, removed, changed, reordered = compute_diff(current, rules)
        DETAILS[fw.name] = (f"{len(added)} alta(s), {len(removed)} baja(s), {len(changed)} modificada(s), "
                            f"{len(unmanaged)} regla(s) fuera del archivo")
        for r in added:
            LOG.info("[%s]  + alta       %s", fw.name, r.describe())
        for r in changed:
            LOG.info("[%s]  ~ modificada %s", fw.name, r.describe())
        for rid in removed:
            LOG.info("[%s]  - baja       %s", fw.name, rid)
        if reordered:
            LOG.info("[%s]  ~ cambia el orden de las reglas", fw.name)
        for line in unmanaged:
            LOG.warning("[%s]  ! deriva (regla fuera del archivo, se eliminará): %s", fw.name, line)

        needs_hook = not (exists and hooked)
        if not (added or removed or changed or reordered or unmanaged or needs_hook):
            LOG.info("[%s] sin cambios", fw.name)
            return "sin cambios"

        if dry_run:
            LOG.info("[%s] DRY-RUN: no se aplicó ningún cambio", fw.name)
            return "dry-run"

        baseline = run_checks(fw)

        # Respaldo
        rc, backup_text, err = fw.sudo("iptables-save")
        if rc != 0:
            raise RuntimeError(f"no se pudo respaldar (código {rc}): {err.strip()}")
        if not backup_text.strip():
            # Con iptables-nft, un equipo sin reglas puede no devolver nada. Se respalda
            # la tabla filter vacía para que el rollback elimine lo que se agregue.
            backup_text = EMPTY_FILTER
        backup_dir = BASE / "backups"
        backup_dir.mkdir(exist_ok=True)
        backup_path = backup_dir / f"{fw.name}_{dt.datetime.now():%Y%m%d_%H%M%S}.rules"
        backup_path.write_text(backup_text, encoding="utf-8")
        LOG.info("[%s] respaldo guardado en %s", fw.name, backup_path)
        BACKUPS[fw.name] = (backup_text, backup_path)

        # Aplicación atómica
        rc, _, err = fw.sudo("iptables-restore --noflush", build_restore(fw.chain, rules, needs_hook))
        if rc != 0:
            LOG.error("[%s] iptables-restore rechazó el cambio (nada se aplicó): %s", fw.name, err.strip())
            return "error"
        LOG.info("[%s] reglas aplicadas", fw.name)

        # Verificación
        problems = []
        try:
            _, now, now_unmanaged = read_chain(fw)
            if now != [(r.id, r.digest) for r in rules] or now_unmanaged:
                problems.append("el estado final no coincide con el archivo")
            probe = Firewall(fw.name, {"host": fw.host, "port": fw.port, "user": fw.user,
                                       "key": fw.key, "chain": fw.chain}, fw.trust_new)
            probe.connect()
            probe.close()
            for check, ok_before in baseline.items():
                if ok_before and fw.run(check, timeout=15)[0] != 0:
                    problems.append(f"falló la comprobación: {check}")
        except Exception as exc:  # noqa: BLE001
            problems.append(f"no se pudo verificar ({exc})")

        if problems:
            for p in problems:
                LOG.error("[%s] verificación: %s", fw.name, p)
            return "rollback OK" if rollback(fw, backup_text, backup_path) else "ROLLBACK FALLIDO"

        LOG.info("[%s] verificación correcta", fw.name)
        if persist:
            rc, _, err = fw.sudo("netfilter-persistent save")
            LOG.info("[%s] reglas guardadas de forma persistente", fw.name) if rc == 0 else LOG.warning(
                "[%s] no se pudo persistir: %s", fw.name, err.strip())
        return "aplicado"
    finally:
        fw.close()


# --------------------------------------------------------------------------- #
# Verificación con pyATS (post-cambio)
# --------------------------------------------------------------------------- #
def run_pyats(fase: str = "despues", timeout: int = 300) -> bool:
    """Ejecuta pruebas_red.py con el Python del entorno de pyATS. True si todas pasan."""
    py = os.environ.get("PYATS_PYTHON", str(Path.home() / "pyats-env" / "bin" / "python"))
    script = BASE / "pruebas_red.py"
    if not Path(py).exists() or not script.exists():
        LOG.error("pyATS no disponible (%s / %s): se considera verificación fallida", py, script)
        return False
    LOG.info("ejecutando pruebas pyATS (fase %s)...", fase)
    try:
        proc = subprocess.run([py, str(script), "--fase", fase], cwd=BASE,
                              capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        LOG.error("las pruebas pyATS excedieron %d s", timeout)
        return False
    for line in proc.stdout.splitlines():
        if "Evidencia guardada" in line:
            LOG.info("%s", line.strip())
    LOG.info("pyATS terminó con código %d", proc.returncode)
    return proc.returncode == 0


def rollback_applied(inventory: dict, results: dict, trust_new: bool) -> None:
    """Restaura el respaldo de cada firewall que se acaba de modificar."""
    for name, status in list(results.items()):
        if status != "aplicado" or name not in BACKUPS:
            continue
        text, path = BACKUPS[name]
        fw = Firewall(name, inventory[name], trust_new)
        try:
            fw.connect()
            results[name] = "rollback OK" if rollback(fw, text, path) else "ROLLBACK FALLIDO"
        except Exception as exc:  # noqa: BLE001
            LOG.error("[%s] el rollback tras pyATS falló: %s", name, exc)
            results[name] = "ROLLBACK FALLIDO"
        finally:
            fw.close()
        DETAILS[name] = "revertido: las pruebas pyATS fallaron tras aplicar"


# --------------------------------------------------------------------------- #
# Alertas (Telegram)
# --------------------------------------------------------------------------- #
def classify(status: str):
    """Devuelve (severidad, evento, acción recomendada) o None si no hay que avisar."""
    if status in ("sin cambios", "dry-run"):
        return None
    if status == "aplicado":
        return ("INFO", "Reglas actualizadas y verificadas",
                "Sin acción requerida. El respaldo previo quedó en backups/.")
    if status == "rollback OK":
        return ("ALTA", "Cambio revertido: falló la verificación",
                "Se restauró el respaldo. Revise las comprobaciones y las reglas antes de reintentar.")
    if status == "ROLLBACK FALLIDO":
        return ("CRITICA", "No se pudo revertir el cambio",
                "Intervención manual: restaurar el respaldo de backups/ en el equipo.")
    return ("ALTA", "No se pudo completar la actualización",
            "Verifique conectividad, SSH y sudo del equipo y vuelva a ejecutar el script.")


def build_alert(name: str, status: str, user: str):
    info = classify(status)
    if info is None:
        return None
    severity, event, action = info
    lines = [
        f"[{severity}] {name}: {event}",
        f"Hora: {dt.datetime.now():%Y-%m-%d %H:%M:%S}",
        f"Solicitante: {user}",
        f"Resultado: {status}",
    ]
    if name in DETAILS:
        lines.append(f"Cambios: {DETAILS[name]}")
    lines.append(f"Acción: {action}")
    return "\n".join(lines)[:3500]


def send_telegram(text: str) -> str:
    """Envía el mensaje. Sin credenciales, lo guarda como alerta simulada."""
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat:
        (BASE / "logs").mkdir(exist_ok=True)
        with open(BASE / "logs" / "alertas_simuladas.log", "a", encoding="utf-8") as fh:
            fh.write(f"--- {dt.datetime.now():%Y-%m-%d %H:%M:%S} ---\n{text}\n")
        return "simulada (sin credenciales de Telegram)"
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=10) as resp:
            return "enviada" if resp.status == 200 else f"falló (HTTP {resp.status})"
    except urllib.error.HTTPError as exc:
        return f"falló (HTTP {exc.code})"
    except Exception as exc:  # noqa: BLE001
        # Solo el tipo de error: el mensaje podría incluir la URL con el token.
        return f"falló ({type(exc).__name__})"


def notify(results: dict, enabled: bool):
    if not enabled:
        return
    user = getpass.getuser()
    for name, status in results.items():
        text = build_alert(name, status, user)
        if text:
            LOG.info("[%s] alerta de Telegram: %s", name, send_telegram(text))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def setup_logging():
    (BASE / "logs").mkdir(exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s")
    file_h = logging.FileHandler(BASE / "logs" / f"fw_update_{dt.date.today():%Y%m%d}.log", encoding="utf-8")
    console = logging.StreamHandler()
    for h in (file_h, console):
        h.setFormatter(fmt)
        LOG.addHandler(h)
    LOG.setLevel(logging.INFO)


def main() -> int:
    ap = argparse.ArgumentParser(description="Actualiza reglas de firewall desde archivos YAML.")
    ap.add_argument("--inventory", type=Path, default=BASE / "inventory.yml")
    ap.add_argument("--rules", type=Path, default=BASE / "rules.yml")
    ap.add_argument("--whitelist", type=Path, default=BASE / "whitelist.yml")
    ap.add_argument("--only", nargs="+", metavar="FW", help="limitar a estos firewalls")
    ap.add_argument("--dry-run", action="store_true", help="solo mostrar cambios, sin aplicar")
    ap.add_argument("--persist", action="store_true", help="guardar con netfilter-persistent tras aplicar")
    ap.add_argument("--trust-new-hosts", action="store_true", help="aceptar claves SSH nuevas (solo laboratorio)")
    ap.add_argument("--verify-pyats", action="store_true",
                    help="tras aplicar, ejecutar pruebas pyATS y revertir todo si fallan")
    ap.add_argument("--no-notify", action="store_true", help="no enviar alertas de Telegram")
    ap.add_argument("--test-notify", action="store_true", help="enviar una alerta de prueba y salir")
    args = ap.parse_args()

    setup_logging()
    LOG.info("=== Inicio (usuario: %s, dry-run: %s) ===", getpass.getuser(), args.dry_run)
    if args.test_notify:
        LOG.info("alerta de prueba: %s", send_telegram(
            f"[INFO] Prueba de alertas\nHora: {dt.datetime.now():%Y-%m-%d %H:%M:%S}\n"
            f"Solicitante: {getpass.getuser()}\nResultado: canal de notificación operativo"))
        return 0

    inventory = (load_yaml(args.inventory) or {}).get("firewalls", {})
    if not inventory:
        LOG.error("inventory.yml no define firewalls")
        return 2

    whitelist, wl_errors = load_whitelist(load_yaml(args.whitelist))
    rules, expired, errors, warnings = parse_rules(
        load_yaml(args.rules), whitelist, list(inventory), dt.date.today())
    errors = wl_errors + errors

    for w in warnings:
        LOG.warning("AVISO %s", w)
    for r in expired:
        LOG.info("regla caducada, se omite: %s (expiró %s)", r.id, r.expires)
    if errors:
        for e in errors:
            LOG.error("VALIDACIÓN %s", e)
        LOG.error("Hay %d error(es) de validación: no se aplicó nada.", len(errors))
        if not args.dry_run and not args.no_notify:
            LOG.info("alerta de Telegram: %s", send_telegram(
                f"[MEDIA] Validación fallida\nHora: {dt.datetime.now():%Y-%m-%d %H:%M:%S}\n"
                f"Solicitante: {getpass.getuser()}\nResultado: {len(errors)} error(es), no se aplicó nada\n"
                "Acción: Corrija el archivo de reglas y vuelva a ejecutar."))
        return 2

    targets = args.only or list(inventory)
    unknown = [t for t in targets if t not in inventory]
    if unknown:
        LOG.error("Firewalls desconocidos en --only: %s", unknown)
        return 2

    if args.verify_pyats and not args.dry_run:
        LOG.info("--- Comprobación previa: servidores y enlaces vivos (desde cada firewall) ---")
        caidos = []
        for name in targets:
            fw = Firewall(name, inventory[name], args.trust_new_hosts)
            try:
                fw.connect()
                caidos += [f"{name}: {c}" for c, ok in run_checks(fw).items() if not ok]
            except Exception as exc:  # noqa: BLE001
                caidos.append(f"{name}: sin acceso SSH ({exc})")
            finally:
                fw.close()
        if caidos:
            for c in caidos:
                LOG.error("PREVIO falló: %s", c)
            LOG.error("Hay equipos sin responder: no se aplicó nada, las pruebas pyATS no serían concluyentes.")
            if not args.no_notify:
                LOG.info("alerta de Telegram: %s", send_telegram(
                    f"[MEDIA] Comprobación previa fallida\nHora: {dt.datetime.now():%Y-%m-%d %H:%M:%S}\n"
                    f"Solicitante: {getpass.getuser()}\nResultado: {len(caidos)} comprobación(es) sin respuesta, no se aplicó nada\n"
                    "Acción: Verifique que los servidores y firewalls estén encendidos."))
            return 3
        LOG.info("comprobación previa correcta")

    results = {}
    for name in targets:
        fw_rules = [r for r in rules if name in r.firewalls]
        LOG.info("--- %s (%s) : %d regla(s) deseadas ---", name, inventory[name]["host"], len(fw_rules))
        try:
            results[name] = deploy(Firewall(name, inventory[name], args.trust_new_hosts),
                                   fw_rules, args.dry_run, args.persist)
        except Exception as exc:  # noqa: BLE001
            LOG.error("[%s] fallo: %s", name, exc)
            results[name] = f"error: {exc}"

    if args.verify_pyats and not args.dry_run and any(v == "aplicado" for v in results.values()):
        if not run_pyats("despues"):
            LOG.error("pyATS: las pruebas fallaron, se revierten los cambios aplicados")
            rollback_applied(inventory, results, args.trust_new_hosts)
        else:
            LOG.info("pyATS: todas las pruebas pasaron")

    LOG.info("=== Resumen ===")
    for name, status in results.items():
        LOG.info("%-10s %s", name, status)
    notify(results, enabled=not args.dry_run and not args.no_notify)
    ok = {"sin cambios", "aplicado", "dry-run"}
    return 0 if all(s in ok for s in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
