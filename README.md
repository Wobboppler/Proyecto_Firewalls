# Automatización de reglas de firewall desde archivo (GNS3 + iptables + pyATS)

Proyecto final de **Automatización de Redes** (PUCMM).

Las reglas de tres firewalls Linux se definen en un archivo YAML, que es la fuente única de verdad. Un script en Python las valida, compara con el estado real de cada firewall, aplica solo lo necesario, verifica el resultado con pruebas de pyATS y, si algo falla, revierte solo y avisa por Telegram.

## 1\. Problema y solución

||Antes (manual)|Ahora (automatizado)|
|-|-|-|
|Cambio de reglas|Entrar a cada firewall por SSH/GUI y editar una por una|Editar `rules.yml` y ejecutar un comando|
|Errores|Tipeos, reglas duplicadas o desordenadas, firewalls distintos entre sí|Validación previa, diff y estado idéntico en todos|
|Respaldo y retorno|Normalmente ninguno|Respaldo fechado antes de cada cambio y rollback automático|
|Pruebas|A mano, si se hacen|pyATS compara el comportamiento de la red antes y después|
|Trazabilidad|Poca|Git, logs, respaldos, evidencias JSON y alertas|
|Aviso al equipo|Ninguno|Alerta con severidad por Telegram|

## 2\. Arquitectura del laboratorio

Laboratorio en **GNS3 2.2** con **GNS3 VM** (VMware Workstation). Los nodos Linux son Debian 12 y los firewalls usan `iptables`.

```
                     NAT (solo para instalar paquetes / Telegram)
                        |
                      admin  ---- ejecuta fw\_update.py y pyATS
                        |
                    SW-MGMT  (192.168.56.0/24, gestión)
        .-------------+------------+------------+----------.
       fw1           fw2          fw3        atacante      srv1
        |             |            |            |
   10.10.10.0/24  10.10.20.0/24 10.10.30.0/24    |
      srv1           srv2         srv3        SW-EXT (172.16.0.0/24)
        \\             |            /             |
         '------ cada firewall tiene una pata en 172.16.0.0/24 ------'
```

|Nodo|Función|Direcciones|
|-|-|-|
|`admin`|Ejecuta el script y las pruebas|192.168.56.100 (gestión)|
|`fw1`, `fw2`, `fw3`|Firewalls Debian con `iptables`|192.168.56.10 / .11 / .12 (gestión); 172.16.0.1 / .2 / .3 (externa); 10.10.10.1 / 20.1 / 30.1 (LAN)|
|`atacante`|Origen del tráfico bloqueado y punto de pruebas de pyATS|172.16.0.50 y 192.168.56.50|
|`srv1`, `srv2`, `srv3`|Servidores protegidos, uno detrás de cada firewall|10.10.10.20 / 10.10.20.20 / 10.10.30.20 (srv1 también 192.168.56.20)|
|`SW-MGMT`, `SW-EXT`|Switches Ethernet de GNS3|—|

Las IPs se configuran con `systemd-networkd` (archivos en `/etc/systemd/network/`). La red de gestión 192.168.56.0/24 es solo para que `admin` controle los equipos. Las pruebas de tráfico viajan por la red externa y las LAN.

## 3\. Tecnologías

* **Python 3**: `paramiko` (SSH), `PyYAML`.
* **iptables / iptables-restore**: cadena propia `AUTOFW` enganchada a `FORWARD`.
* **SSH con llaves** y usuario `automation` con `sudoers` limitado.
* **pyATS** (`aetest`, testbed) con **unicon**, en un entorno virtual aparte.
* **Telegram Bot API** para las alertas.
* **Git / GitHub** para el historial de cambios.
* **GNS3 y GNS3 VM**.

## 4\. Archivos del repositorio

|Archivo / carpeta|Contenido|
|-|-|
|`fw\_update.py`|Script principal: validar, comparar, respaldar, aplicar, verificar, revertir, notificar|
|`rules.yml`|Reglas deseadas (fuente única de verdad)|
|`inventory.yml`|Firewalls (host, usuario, llave, cadena) y comprobaciones previas|
|`whitelist.yml`|Direcciones protegidas que nunca deben bloquearse|
|`testbed.yml`|Equipo desde el que pyATS lanza las pruebas (`atacante`)|
|`pruebas\_red.py`|Pruebas pyATS de conectividad (fases `antes` y `despues`)|
|`evidencias/`|Resultados JSON de pyATS, contadores de `iptables` y registros|
|`backups/`, `logs/`|Respaldos de cada firewall y log de cada ejecución|

Formato de una regla en `rules.yml`:

```yaml
- id: bloq-atacante-ssh
  firewall: all            # all, o el nombre de un firewall
  action: drop             # drop | reject | accept
  src: 172.16.0.50
  dst: 10.10.0.0/16
  proto: tcp               # tcp | udp | icmp | all
  dport: 22                # opcional
  comment: "SSH desde el atacante bloqueado"
  expires: 2026-12-31      # opcional: pasada esa fecha la regla se retira
```

## 5\. Cómo funciona

Cada regla se instala en la cadena `AUTOFW` con una etiqueta en el comentario (`fwauto:<id>:<hash>`). Así el script distingue sus reglas de las demás y detecta cuáles cambiaron.

Ciclo de una ejecución:

1. **Validar** `rules.yml`, `inventory.yml` y `whitelist.yml`. Si hay errores o una regla choca con la lista blanca, no toca ningún firewall.
2. **Comprobación previa** (con `--verify-pyats`): cada firewall hace ping a su servidor y al atacante. Si algo no responde, no aplica nada, para que las pruebas no den resultados engañosos.
3. **Diff** contra lo que hay en `AUTOFW`: altas, bajas, cambios y reglas fuera del archivo (*drift*).
4. **Respaldo** con `iptables-save`, guardado en `backups/` con fecha.
5. **Aplicar** de forma atómica con `iptables-restore --noflush`.
6. **Verificar** el estado final y las comprobaciones del inventario. Si algo falla, rollback inmediato de ese firewall.
7. **pyATS** (con `--verify-pyats`): ejecuta `pruebas\_red.py --fase despues`. Si falla, **revierte todos los firewalls** modificados.
8. **Notificar** por Telegram.

Propiedades:

* **Idempotente**: ejecutarlo dos veces seguidas da "sin cambios".
* **Deriva**: una regla manual dentro de `AUTOFW` se detecta y se elimina.
* **Expiración**: una regla con `expires` vencido se omite y se retira.
* **Simulación**: `--dry-run` muestra los cambios sin aplicar nada.

## 6\. Alertas de Telegram

Formato: `\[SEVERIDAD] fwN: evento / Hora / Solicitante / Resultado / Cambios / Acción`.

|Severidad|Cuándo|
|-|-|
|INFO|Reglas aplicadas correctamente|
|MEDIA|Validación o comprobación previa fallida; no se aplicó nada|
|ALTA|Rollback correcto tras un error o tras fallar pyATS|
|CRÍTICA|El rollback falló: hay que intervenir a mano|

El token y el chat ID se leen de variables de entorno (`TELEGRAM\_BOT\_TOKEN`, `TELEGRAM\_CHAT\_ID`) y **nunca van en el repositorio**. Sin ellas, el script registra la alerta como simulada.

## 7\. Pruebas con pyATS

`pruebas\_red.py` se conecta por SSH a `atacante` y comprueba, con ping y conexiones TCP:

|Caso|Fase `antes`|Fase `despues`|
|-|-|-|
|Ping a srv1, srv2 y srv3|alcanzable|bloqueado|
|SSH (22) y HTTP (80) a srv1|alcanzable|bloqueado|
|Ping a la puerta de enlace de fw1, fw2 y fw3 (control)|alcanzable|alcanzable|

Cada ejecución guarda un JSON en `evidencias/pyats/`.

Un servidor apagado también aparece como "bloqueado". Por eso la comprobación previa de `fw\_update.py` confirma antes que todos los equipos responden, y los contadores de `iptables -L AUTOFW -v -n` demuestran que fue el firewall quien descartó el tráfico.

## 8\. Reproducir el laboratorio

### 8.1 Requisitos

* Windows 11 con virtualización activada (Hyper-V/VBS desactivados si interfieren con VMware).
* VMware Workstation, **GNS3 2.2** y **GNS3 VM** (misma versión).
* Plantilla Debian 12 en GNS3 para los nodos Linux.

### 8.2 Topología

1. Crear en GNS3 los nodos `admin`, `fw1`, `fw2`, `fw3`, `atacante`, `srv1`, `srv2` y `srv3`, y dos switches (`SW-MGMT`, `SW-EXT`).
2. Conectar todos los nodos a `SW-MGMT`. Cada firewall tiene además una pata hacia `SW-EXT` y otra hacia la LAN de su servidor, y `atacante` se conecta a `SW-EXT`.
3. En los nodos Debian los adaptadores empiezan en `ens4`.
4. Asignar IPs fijas con `systemd-networkd`. Ejemplo:

```bash
printf '\[Match]\\nName=ens5\\n\[Network]\\nAddress=192.168.56.50/24\\n' | sudo tee /etc/systemd/network/06-ens5.network
sudo systemctl restart systemd-networkd
```

5. En los firewalls, activar el reenvío: `net.ipv4.ip\_forward=1` en `/etc/sysctl.d/99-forward.conf`.
6. En `srv1`, levantar un servidor web de prueba: `cd /tmp \&\& sudo nohup python3 -m http.server 80 >/tmp/http.log 2>\&1 \&`.

### 8.3 Acceso por SSH

En `admin`:

```bash
ssh-keygen -t ed25519 -f \~/.ssh/fwlab -N ""
ssh-copy-id -i \~/.ssh/fwlab.pub automation@192.168.56.10   # y .11, .12
ssh-copy-id -i \~/.ssh/fwlab.pub debian@192.168.56.50       # atacante, para pyATS
```

En cada firewall, el usuario `automation` solo puede ejecutar con `sudo` los comandos de `iptables` y `netfilter-persistent` que necesita el script (archivo en `/etc/sudoers.d/`).

### 8.4 Software en `admin`

```bash
sudo apt install -y python3-paramiko python3-yaml git python3-venv
python3 -m venv \~/pyats-env
source \~/pyats-env/bin/activate
pip install pyats unicon
deactivate
```

`admin` necesita salida a internet para instalar paquetes y enviar alertas. En GNS3 se conecta temporalmente un nodo **NAT** a un adaptador libre y se ejecuta `sudo dhclient ens5`.

Instalar `paramiko` en el sistema, y no en el entorno de pyATS, es lo que permite ejecutar `fw\_update.py` con `/usr/bin/python3`. El script lanza pyATS con `\~/pyats-env/bin/python`. Otra ruta se indica con la variable `PYATS\_PYTHON`.

### 8.5 Telegram

1. Crear un bot con **@BotFather** y copiar el token.
2. Obtener el chat ID (por ejemplo con `getUpdates` del bot, tras escribirle un mensaje).
3. Guardarlos fuera del repositorio, con comillas:

```bash
cat > \~/.fwenv <<'EOF'
export TELEGRAM\_BOT\_TOKEN="<token>"
export TELEGRAM\_CHAT\_ID="<chat\_id>"
EOF
chmod 600 \~/.fwenv
source \~/.fwenv
/usr/bin/python3 fw\_update.py --test-notify
```

## 9\. Uso

```bash
cd \~/fwproyecto
source \~/.fwenv

# 1. Estado de referencia (red sana, sin reglas)
source \~/pyats-env/bin/activate
python3 pruebas\_red.py --fase antes

# 2. Ver qué cambiaría
/usr/bin/python3 fw\_update.py --dry-run

# 3. Aplicar con verificación pyATS y rollback automático
/usr/bin/python3 fw\_update.py --verify-pyats
```

Opciones de `fw\_update.py`:

|Opción|Efecto|
|-|-|
|`--dry-run`|Muestra los cambios sin aplicar nada|
|`--verify-pyats`|Comprobación previa, pruebas pyATS posteriores y rollback global si fallan|
|`--only fw1 fw2`|Limita la ejecución a esos firewalls|
|`--persist`|Guarda las reglas con `netfilter-persistent`|
|`--no-notify`|No envía alertas de Telegram|
|`--test-notify`|Envía una alerta de prueba y termina|
|`--trust-new-hosts`|Acepta llaves SSH nuevas (solo laboratorio)|

Códigos de salida: `0` correcto, `1` algún firewall con error o rollback, `2` validación fallida, `3` comprobación previa fallida.

## 10\. Escenarios probados

|Prueba|Resultado|
|-|-|
|Simulación (`--dry-run`)|Muestra las altas y no cambia nada|
|Aplicación en 3 firewalls|`aplicado` en fw1, fw2 y fw3|
|Idempotencia|Segunda ejecución: "sin cambios"|
|Deriva|Una regla manual en `AUTOFW` se detecta y se elimina|
|Lista blanca|Una regla sobre una IP protegida se rechaza sin tocar los firewalls|
|Firewall apagado|Error en ese equipo; se recupera al reejecutar|
|Rollback (fallo simulado)|Restaura el respaldo y avisa con alerta ALTA|
|pyATS antes|8/8: todo alcanzable|
|pyATS después|8/8: srv1, srv2, srv3 bloqueados; controles alcanzables|
|Contadores `AUTOFW`|Las tres reglas descartan paquetes durante la prueba|
|pyATS falla (`FORZAR\_FALLO=1`)|8/9: rollback automático de los 3 firewalls y alertas enviadas|

Para repetir la demostración del rollback automático:

```bash
FORZAR\_FALLO=1 /usr/bin/python3 fw\_update.py --verify-pyats
```

`FORZAR\_FALLO=1` añade a `pruebas\_red.py` un caso que falla a propósito. Solo sirve para la demostración.

## 11\. Resultados y métricas

Medidos en el laboratorio (de las ejecuciones guardadas en `evidencias/`):

|Métrica|Valor|
|-|-|
|Firewalls actualizados en una ejecución|3|
|Tiempo de aplicar reglas en un firewall (conexión, diff, respaldo, aplicación y verificación)|\~1 a 3 s|
|Ejecución completa con pyATS, desde el inicio hasta el aviso por Telegram|\~45 a 50 s|
|Pruebas pyATS antes / después|8 de 8 / 8 de 8|
|Rollback de 3 firewalls tras fallar pyATS|menos de 1 s por firewall|

Para completar en la entrega, medir el mismo cambio hecho a mano (entrar por SSH a los 3 firewalls y escribir las reglas) con un cronómetro, y poner aquí la comparación.

## 12\. Limitaciones

* Las reglas de `iptables` **no persisten tras un reinicio** a menos que se use `--persist` (requiere `iptables-persistent`). Sin eso, se reaplican ejecutando de nuevo `fw\_update.py`.
* Las pruebas de `pruebas\_red.py` están escritas para las reglas de este laboratorio. Si cambias `rules.yml`, ajusta la lista `CASOS`.
* Los firewalls son nodos Linux con `iptables`, no equipos de un fabricante concreto. La idea sirve para otros con otro "adaptador".
* `--trust-new-hosts` y `StrictHostKeyChecking=no` son aceptables solo en laboratorio.

## 13\. Seguridad

* Autenticación por llave SSH y usuario con `sudo` limitado.
* Sin contraseñas ni tokens en el repositorio. El token de Telegram vive en `\~/.fwenv` (`chmod 600`).
* `.gitignore` excluye llaves, `\_\_pycache\_\_` y archivos con secretos.
* La lista blanca evita bloquear la gestión, las puertas de enlace y los servidores.

## 14\. Autor

Manuel Alejandro Genao: PUCMM, Automatización de Redes.

