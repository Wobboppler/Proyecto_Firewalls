#!/usr/bin/env python3
# =============================================================================
# pruebas_red.py  -  Validación de las reglas de firewall con pyATS (aetest)
# =============================================================================
# QUÉ HACE
#   Se conecta por SSH al nodo "atacante" (definido en testbed.yml) y, desde
#   ahí, intenta llegar a los servidores protegidos (ping, SSH, HTTP) y a las
#   puertas de enlace de los firewalls. Compara lo que observa con lo que
#   DEBERÍA pasar y guarda la evidencia en un JSON.
#
# POR QUÉ DESDE EL ATACANTE
#   Las reglas de rules.yml bloquean el tráfico de 172.16.0.50 (el atacante)
#   hacia las LAN 10.10.0.0/16. La única forma real de comprobar que el
#   bloqueo funciona es generar ese tráfico desde el propio atacante.
#
# ESTRUCTURA DE pyATS aetest (lo que se ve en el reporte)
#   CommonSetup   -> se conecta al atacante
#   Testcase      -> "Conectividad": un paso (step) por cada caso de CASOS
#   CommonCleanup -> guarda el JSON de evidencia y se desconecta
#
# CÓMO SE EJECUTA
#   python pruebas_red.py --fase antes      (manual, ANTES de aplicar reglas)
#   python pruebas_red.py --fase despues    (fw_update.py --verify-pyats lo
#                                            llama automáticamente así)
#   FORZAR_FALLO=1 python pruebas_red.py    (añade un caso que falla a
#                                            propósito: demo del rollback)
# Código de salida: 0 si TODAS las pruebas pasan, 1 si alguna falla.
# fw_update.py usa ese código para decidir si revierte los cambios.
# =============================================================================
"""Pruebas de conectividad con pyATS (aetest) para validar las reglas de los firewalls.

Se ejecutan DESDE el nodo "atacante" (definido en testbed.yml) hacia los servidores
protegidos y hacia las puertas de enlace de los firewalls.

  --fase antes    : todo debe ser alcanzable (red sana antes de aplicar las reglas).
  --fase despues  : lo bloqueado por las reglas no debe responder; los controles sí.

Cada ejecución guarda un JSON con la evidencia en evidencias/pyats/.
"""
# --- Librería estándar ---
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

# aetest: el motor de casos de prueba de pyATS (setup, testcases, steps, cleanup).
from pyats import aetest

# Carpeta del proyecto: de aquí se lee testbed.yml y aquí se guarda la evidencia.
BASE = Path(__file__).resolve().parent
# Fase de la prueba: "antes" o "despues". La cambia main() según --fase.
# Es global porque aetest crea las clases de prueba por su cuenta y así
# todas pueden leerla.
FASE = "despues"
# Aquí se acumula el resultado de cada caso para escribir el JSON al final.
RESULTADOS: list = []
# Busca "RES=<número>" en la salida del comando (ver comando()).
RES_RE = re.compile(r"RES=(\d+)")

# -----------------------------------------------------------------------------
# CASOS DE PRUEBA. Cada tupla es:
#   id, tipo (icmp/tcp), destino, puerto, ¿alcanzable ANTES?, ¿alcanzable DESPUÉS?, descripción
# - srv1/2/3-ping, srv1-ssh, srv1-http: ANTES de aplicar las reglas deben
#   responder; DESPUÉS deben estar bloqueados (eso prueba que las reglas
#   funcionan).
# - control-fw1/2/3: deben responder SIEMPRE. Prueban que no se bloqueó de más
#   (la red sigue viva y el atacante no quedó simplemente desconectado).
# Nota: estos casos están escritos a mano; no se generan desde rules.yml.
# -----------------------------------------------------------------------------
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
# Caso trampa: espera que fw1 (172.16.0.1) NO responda, pero sí responde.
# Esta prueba siempre falla -> pyATS devuelve 1 -> fw_update.py hace rollback.
if os.environ.get("FORZAR_FALLO") == "1":
    CASOS.append(("demo-fallo", "icmp", "172.16.0.1", None, True, False, "DEMO: fallo forzado para probar el rollback"))


# Arma el comando de shell que se ejecuta en el atacante:
#   icmp: ping -c2 -W2 <destino>   (2 pings, espera máx. 2 s por respuesta)
#   tcp : timeout 3 bash -c '</dev/tcp/<destino>/<puerto>'
#         (bash intenta abrir una conexión TCP; si la regla hace DROP, el
#          intento quedaría colgado, por eso se corta a los 3 s)
# La salida se descarta (>/dev/null) y solo se imprime "RES=<código>":
# 0 = respondió (alcanzable), cualquier otro valor = no respondió.
def comando(tipo: str, destino: str, puerto) -> str:
    """El código de salida se imprime como RES=n; el eco del comando no contiene dígitos tras RES=."""
    if tipo == "icmp":
        return f"ping -c2 -W2 {destino} >/dev/null 2>&1; echo RES=$?"
    return f"timeout 3 bash -c '</dev/tcp/{destino}/{puerto}' >/dev/null 2>&1; echo RES=$?"


# Lee el ÚLTIMO "RES=n" de la salida (la terminal puede repetir el comando).
# Devuelve True si n == 0, False si no, y None si no encontró nada
# (salida inesperada -> el caso se marca como fallido, nunca como aprobado).
def alcanzable(salida: str):
    """True/False según el código de salida, o None si no se pudo leer."""
    encontrados = RES_RE.findall(salida)
    return (int(encontrados[-1]) == 0) if encontrados else None


# Qué resultado se espera para este caso según la fase (columna 5 o 6 de la tupla).
def esperado(caso, fase: str) -> bool:
    return caso[4] if fase == "antes" else caso[5]


# -----------------------------------------------------------------------------
# PREPARACIÓN: conexión SSH al atacante usando testbed.yml (la llave se lee del
# HOME del usuario; no hay contraseñas en el archivo).
# learn_hostname=False, init_exec_commands=[] e init_config_commands=[]: el
# atacante es un Linux, no un router Cisco; se desactivan los comandos que
# pyATS envía por defecto a equipos de red.
# -----------------------------------------------------------------------------
class CommonSetup(aetest.CommonSetup):
    @aetest.subsection
    def conectar(self, testbed):
        dispositivo = testbed.devices["atacante"]
        dispositivo.connect(log_stdout=False, learn_hostname=False,
                            init_exec_commands=[], init_config_commands=[])
        self.parent.parameters["fase"] = FASE


# -----------------------------------------------------------------------------
# LA PRUEBA: recorre CASOS y crea un paso (step) por cada uno.
# continue_=True: si un paso falla, se siguen ejecutando los demás; así el
# reporte muestra TODOS los resultados, no solo el primer fallo.
# -----------------------------------------------------------------------------
class Conectividad(aetest.Testcase):
    @aetest.test
    def verificar(self, steps, testbed):
        dispositivo = testbed.devices["atacante"]
        for caso in CASOS:
            ident, tipo, destino, puerto, _, _, descripcion = caso
            with steps.start(f"{ident}: {descripcion}", continue_=True) as paso:
                # Ejecuta el comando en el atacante e interpreta el resultado.
                salida = dispositivo.execute(comando(tipo, destino, puerto), timeout=30)
                visto = alcanzable(salida)
                # Si no se pudo leer el resultado, el caso falla (no se asume éxito).
                if visto is None:
                    RESULTADOS.append({"caso": ident, "descripcion": descripcion, "esperado": esperado(caso, FASE),
                                       "observado": None, "resultado": "Failed"})
                    paso.failed(f"no se pudo interpretar la salida: {salida!r}")
                    continue
                # Aprobado si lo observado coincide con lo esperado. Se guarda en
                # RESULTADOS en forma legible ("alcanzable"/"bloqueado") para el JSON.
                ok = visto == esperado(caso, FASE)
                RESULTADOS.append({"caso": ident, "descripcion": descripcion,
                                   "esperado": "alcanzable" if esperado(caso, FASE) else "bloqueado",
                                   "observado": "alcanzable" if visto else "bloqueado",
                                   "resultado": "Passed" if ok else "Failed"})
                if not ok:
                    paso.failed(f"esperado {'alcanzable' if esperado(caso, FASE) else 'bloqueado'}, "
                                f"observado {'alcanzable' if visto else 'bloqueado'}")


# -----------------------------------------------------------------------------
# CIERRE: guarda la EVIDENCIA en evidencias/pyats/<fase>_<fecha_hora>.json con:
# fase, fecha, cuántas pasaron, total y el detalle de cada caso.
# El mensaje "Evidencia guardada en ..." lo busca fw_update.py para copiarlo a
# su propio log. Al final se desconecta del atacante (si falla, se ignora).
# -----------------------------------------------------------------------------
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


# -----------------------------------------------------------------------------
# PROGRAMA PRINCIPAL
# -----------------------------------------------------------------------------
def main():
    global FASE
    # Lee --fase y lo QUITA de sys.argv antes de llamar a aetest, porque aetest
    # también lee los argumentos y no conoce la opción --fase.
    if "--fase" in sys.argv:
        i = sys.argv.index("--fase")
        FASE = sys.argv[i + 1]
        del sys.argv[i:i + 2]
    if FASE not in ("antes", "despues"):
        sys.exit("--fase debe ser 'antes' o 'despues'")
    # Carga testbed.yml (la descripción del equipo atacante y cómo conectarse).
    from pyats.topology import loader
    banco = loader.load(str(BASE / "testbed.yml"))
    codigo = None
    try:
        # aetest.main ejecuta setup -> testcase -> cleanup. Puede terminar con
        # SystemExit; se captura para decidir aquí el código de salida.
        aetest.main(testbed=banco)
    except SystemExit as exc:
        codigo = exc.code
    # Éxito SOLO si hubo resultados y TODOS pasaron, y aetest no reportó error.
    # Si no se pudo ni conectar (RESULTADOS vacío), cuenta como fallo.
    ok = bool(RESULTADOS) and all(r["resultado"] == "Passed" for r in RESULTADOS)
    sys.exit(0 if ok and not codigo else 1)


# Punto de entrada: se ejecuta solo al llamar el archivo directamente.
if __name__ == "__main__":
    main()
