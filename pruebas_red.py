#!/usr/bin/env python3
"""Pruebas de conectividad con pyATS (aetest) para validar las reglas de los firewalls.

Se ejecutan DESDE el nodo "atacante" (definido en testbed.yml) hacia los servidores
protegidos y hacia las puertas de enlace de los firewalls.

  --fase antes    : todo debe ser alcanzable (red sana antes de aplicar las reglas).
  --fase despues  : lo bloqueado por las reglas no debe responder; los controles sí.

Cada ejecución guarda un JSON con la evidencia en evidencias/pyats/.
"""
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

from pyats import aetest

BASE = Path(__file__).resolve().parent
FASE = "despues"
RESULTADOS: list = []
RES_RE = re.compile(r"RES=(\d+)")

# (id, tipo, destino, puerto, alcanzable_antes, alcanzable_despues, descripción)
CASOS = [
    ("srv1-ping", "icmp", "10.10.10.20", None, True, False, "Ping del atacante a srv1"),
    ("srv2-ping", "icmp", "10.10.20.20", None, True, False, "Ping del atacante a srv2"),
    ("srv3-ping", "icmp", "10.10.30.20", None, True, False, "Ping del atacante a srv3"),
    ("srv1-ssh", "tcp", "10.10.10.20", 22, True, False, "SSH del atacante a srv1"),
    ("srv1-http", "tcp", "10.10.10.20", 80, True, False, "HTTP del atacante a srv1"),
    ("control-fw1", "icmp", "172.16.0.1", None, True, True, "Control: ping a la puerta de enlace fw1"),
    ("control-fw2", "icmp", "172.16.0.2", None, True, True, "Control: ping a la puerta de enlace fw2"),
    ("control-fw3", "icmp", "172.16.0.3", None, True, True, "Control: ping a la puerta de enlace fw3"),
]

# Solo para demostrar el rollback automático: con FORZAR_FALLO=1 se añade un caso cuyo
# resultado esperado es falso a propósito (fw1 responde, pero se "espera" bloqueado).
if os.environ.get("FORZAR_FALLO") == "1":
    CASOS.append(("demo-fallo", "icmp", "172.16.0.1", None, True, False,
                  "DEMO: fallo forzado para probar el rollback"))


def comando(tipo: str, destino: str, puerto) -> str:
    """El código de salida se imprime como RES=n; el eco del comando no contiene dígitos tras RES=."""
    if tipo == "icmp":
        return f"ping -c2 -W2 {destino} >/dev/null 2>&1; echo RES=$?"
    return f"timeout 3 bash -c '</dev/tcp/{destino}/{puerto}' >/dev/null 2>&1; echo RES=$?"


def alcanzable(salida: str):
    """True/False según el código de salida, o None si no se pudo leer."""
    encontrados = RES_RE.findall(salida)
    return (int(encontrados[-1]) == 0) if encontrados else None


def esperado(caso, fase: str) -> bool:
    return caso[4] if fase == "antes" else caso[5]


class CommonSetup(aetest.CommonSetup):
    @aetest.subsection
    def conectar(self, testbed):
        dispositivo = testbed.devices["atacante"]
        dispositivo.connect(log_stdout=False, learn_hostname=False,
                            init_exec_commands=[], init_config_commands=[])
        self.parent.parameters["fase"] = FASE


class Conectividad(aetest.Testcase):
    @aetest.test
    def verificar(self, steps, testbed):
        dispositivo = testbed.devices["atacante"]
        for caso in CASOS:
            ident, tipo, destino, puerto, _, _, descripcion = caso
            with steps.start(f"{ident}: {descripcion}", continue_=True) as paso:
                salida = dispositivo.execute(comando(tipo, destino, puerto), timeout=30)
                visto = alcanzable(salida)
                if visto is None:
                    RESULTADOS.append({"caso": ident, "descripcion": descripcion, "esperado": esperado(caso, FASE),
                                       "observado": None, "resultado": "Failed"})
                    paso.failed(f"no se pudo interpretar la salida: {salida!r}")
                    continue
                ok = visto == esperado(caso, FASE)
                RESULTADOS.append({"caso": ident, "descripcion": descripcion,
                                   "esperado": "alcanzable" if esperado(caso, FASE) else "bloqueado",
                                   "observado": "alcanzable" if visto else "bloqueado",
                                   "resultado": "Passed" if ok else "Failed"})
                if not ok:
                    paso.failed(f"esperado {'alcanzable' if esperado(caso, FASE) else 'bloqueado'}, "
                                f"observado {'alcanzable' if visto else 'bloqueado'}")


class CommonCleanup(aetest.CommonCleanup):
    @aetest.subsection
    def guardar_evidencia(self, testbed):
        carpeta = BASE / "evidencias" / "pyats"
        carpeta.mkdir(parents=True, exist_ok=True)
        marca = dt.datetime.now()
        archivo = carpeta / f"{FASE}_{marca:%Y%m%d_%H%M%S}.json"
        total = len(RESULTADOS)
        pasadas = sum(1 for r in RESULTADOS if r["resultado"] == "Passed")
        archivo.write_text(json.dumps({"fase": FASE, "fecha": marca.isoformat(timespec="seconds"),
                                       "pasadas": pasadas, "total": total, "casos": RESULTADOS},
                                      indent=2, ensure_ascii=False), encoding="utf-8")
        self.parent.parameters["evidencia"] = str(archivo)
        print(f"\nEvidencia guardada en {archivo} ({pasadas}/{total} pruebas superadas)")
        try:
            testbed.devices["atacante"].disconnect()
        except Exception:  # noqa: BLE001
            pass


def main():
    global FASE
    if "--fase" in sys.argv:
        i = sys.argv.index("--fase")
        FASE = sys.argv[i + 1]
        del sys.argv[i:i + 2]
    if FASE not in ("antes", "despues"):
        sys.exit("--fase debe ser 'antes' o 'despues'")
    from pyats.topology import loader
    banco = loader.load(str(BASE / "testbed.yml"))
    codigo = None
    try:
        aetest.main(testbed=banco)
    except SystemExit as exc:
        codigo = exc.code
    ok = bool(RESULTADOS) and all(r["resultado"] == "Passed" for r in RESULTADOS)
    sys.exit(0 if ok and not codigo else 1)


if __name__ == "__main__":
    main()
