#!/usr/bin/env python3
"""Registro de ataques en segundo plano lanzados en terminales externas.

Las ventanas externas se abren con sesion propia (`start_new_session`), por lo
que siguen corriendo aunque el gestor vuelva al menu o se cierre. Este modulo
lleva un registro persistente de esos ataques (por ejemplo deauth continuo)
para poder listarlos y detenerlos desde el menu principal sin tener que buscar
la ventana a mano.

Patron Repository sobre un fichero JSON: `JobsRepository` encapsula el acceso al
estado y acepta la ruta por inyeccion para poder testearlo. Un singleton por
defecto (`getJobsRepository`) da la instancia que usa la aplicacion.

El seguimiento de vida de cada ataque se apoya en el `pidFile` que escribe el
wrapper de `utilitis.terminal`: contiene el PID lider del grupo de procesos del
comando. Si el fichero desaparece o el PID ya no existe, el ataque ha terminado.
"""

from __future__ import annotations

import json
import os
import signal
import tempfile
import time
import uuid
from pathlib import Path
from typing import Optional

from utilitis.common import RED, GREEN, YELLOW, GRAY, BOLD, RESET, announce


# Ruta por defecto del registro. Se guarda en el temporal del sistema, igual que
# los pidFile de utilitis.terminal, porque es estado de ejecucion y no debe
# acabar en el repositorio.
defaultJobsFile = Path(tempfile.gettempdir()) / "aircrackmanager_jobs.json"


def _readPid(pidFile: str) -> Optional[int]:
    """Lee el PID lider de grupo escrito por el wrapper del terminal.

    Args:
        pidFile: Ruta al fichero de PID.

    Returns:
        El PID como entero, o None si el fichero no existe o es invalido.
    """
    try:
        raw = Path(pidFile).read_text(encoding="utf-8").strip()
        return int(raw) if raw.isdigit() else None
    except Exception:
        return None


def _pidAlive(pid: Optional[int]) -> bool:
    """Indica si un PID sigue vivo en el sistema.

    Args:
        pid: PID a comprobar.

    Returns:
        True si el proceso existe, False en caso contrario o fuera de POSIX.
    """
    if pid is None or os.name != "posix":
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # Existe pero no es nuestro; a efectos de seguimiento, sigue vivo.
        return True
    except Exception:
        return False


class JobsRepository:
    """Acceso al registro persistente de ataques en segundo plano.

    Encapsula la lectura/escritura del fichero JSON y las operaciones sobre los
    trabajos. La ruta del fichero es inyectable para facilitar los tests.
    """

    def __init__(self, path: Path = defaultJobsFile) -> None:
        """Inicializa el repositorio.

        Args:
            path: Ruta del fichero JSON donde se persisten los trabajos.
        """
        self.path = Path(path)

    def _load(self) -> list[dict]:
        """Lee los trabajos del disco, tolerando fichero inexistente o corrupto.

        Returns:
            Lista de trabajos; lista vacia si no hay nada o el fichero es invalido.
        """
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except Exception:
            # Fichero corrupto: no es critico, se trata como vacio.
            return []
        return data if isinstance(data, list) else []

    def _save(self, jobs: list[dict]) -> None:
        """Persiste la lista de trabajos en disco.

        Args:
            jobs: Lista de trabajos a guardar.
        """
        try:
            self.path.write_text(
                json.dumps(jobs, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except Exception as exc:
            announce(f"No se pudo guardar el registro de ataques: {exc}", level="WARN")

    @staticmethod
    def isAlive(job: dict) -> bool:
        """Comprueba si el ataque de un trabajo sigue ejecutandose.

        Args:
            job: Trabajo tal como se guarda en el registro.

        Returns:
            True si el comando sigue corriendo, False si ya termino.
        """
        return _pidAlive(_readPid(job.get("pidFile", "")))

    def register(
        self,
        title: str,
        jobType: str,
        command: str,
        pidFile: str,
        target: Optional[str] = None,
    ) -> str:
        """Registra un nuevo ataque en segundo plano.

        Args:
            title: Titulo legible del ataque (el mismo de la ventana externa).
            jobType: Tipo corto del ataque, por ejemplo "deauth-client".
            command: Comando real en ejecucion, para referencia del usuario.
            pidFile: Ruta al fichero de PID del wrapper del terminal.
            target: Descripcion del objetivo (essid/bssid), opcional.

        Returns:
            El identificador generado para el trabajo.
        """
        jobs = self._load()
        jobId = uuid.uuid4().hex[:8]
        jobs.append(
            {
                "id": jobId,
                "title": title,
                "type": jobType,
                "command": command,
                "pidFile": pidFile,
                "target": target,
                "startedAt": time.time(),
            }
        )
        self._save(jobs)
        return jobId

    def listActive(self) -> list[dict]:
        """Devuelve los ataques que siguen vivos, purgando los ya terminados.

        Returns:
            Lista de trabajos activos.
        """
        jobs = self._load()
        active = [j for j in jobs if self.isAlive(j)]
        if len(active) != len(jobs):
            # Limpieza perezosa de trabajos ya finalizados.
            self._save(active)
        return active

    def stop(self, jobId: str) -> bool:
        """Detiene un ataque por su identificador y lo elimina del registro.

        Args:
            jobId: Identificador del trabajo a detener.

        Returns:
            True si se envio la señal de parada; False si no se encontro o no
            pudo detenerse.
        """
        jobs = self._load()
        job = next((j for j in jobs if j.get("id") == jobId), None)
        if not job:
            return False

        stopped = self._terminate(job)
        self._save([j for j in jobs if j.get("id") != jobId])
        return stopped

    def stopAll(self) -> int:
        """Detiene todos los ataques registrados y vacia el registro.

        Returns:
            Numero de trabajos a los que se envio la señal de parada.
        """
        jobs = self._load()
        stopped = sum(1 for j in jobs if self._terminate(j))
        self._save([])
        return stopped

    @staticmethod
    def _terminate(job: dict) -> bool:
        """Envia SIGTERM al grupo de procesos del ataque.

        Se mata el grupo completo (como hace utilitis.terminal) para detener
        tanto el comando como la shell que mantiene abierta la ventana.

        Args:
            job: Trabajo a detener.

        Returns:
            True si se envio la señal, False si no habia proceso vivo.
        """
        pid = _readPid(job.get("pidFile", ""))
        if not pid or os.name != "posix":
            return False
        try:
            os.killpg(pid, signal.SIGTERM)
            return True
        except Exception:
            try:
                os.kill(pid, signal.SIGTERM)
                return True
            except Exception:
                return False


# Singleton por defecto para uso de la aplicacion.
_jobsRepository: Optional[JobsRepository] = None


def getJobsRepository() -> JobsRepository:
    """Devuelve el repositorio de trabajos compartido por la aplicacion.

    Returns:
        La instancia singleton de JobsRepository.
    """
    global _jobsRepository
    if _jobsRepository is None:
        _jobsRepository = JobsRepository()
    return _jobsRepository


def registerJob(
    title: str,
    jobType: str,
    command: str,
    pidFile: str,
    target: Optional[str] = None,
) -> str:
    """Atajo para registrar un trabajo en el repositorio por defecto.

    Args:
        title: Titulo legible del ataque.
        jobType: Tipo corto del ataque.
        command: Comando real en ejecucion.
        pidFile: Ruta al fichero de PID del wrapper del terminal.
        target: Descripcion del objetivo, opcional.

    Returns:
        El identificador generado para el trabajo.
    """
    return getJobsRepository().register(title, jobType, command, pidFile, target)


def activeJobsCount() -> int:
    """Devuelve el numero de ataques en segundo plano actualmente activos.

    Returns:
        Cantidad de trabajos vivos.
    """
    return len(getJobsRepository().listActive())


def _formatElapsed(startedAt: float) -> str:
    """Formatea el tiempo transcurrido desde el inicio de un ataque.

    Args:
        startedAt: Marca de tiempo de inicio (epoch).

    Returns:
        Cadena tipo "3m 20s".
    """
    delta = max(0, int(time.time() - startedAt))
    minutes, seconds = divmod(delta, 60)
    return f"{minutes}m {seconds:02d}s"


def jobsMenu() -> None:
    """Menu interactivo para ver y detener los ataques en segundo plano."""
    repo = getJobsRepository()
    while True:
        os.system("cls" if os.name == "nt" else "clear")
        print(f"{BOLD}Ataques activos en segundo plano{RESET}")
        print("-" * 60)

        jobs = repo.listActive()
        if not jobs:
            print(f"{GRAY}No hay ataques en segundo plano.{RESET}")
            print("-" * 60)
            input("\nENTER para volver al menu...")
            return

        for idx, job in enumerate(jobs, start=1):
            target = job.get("target") or "-"
            elapsed = _formatElapsed(job.get("startedAt", time.time()))
            print(f"{GREEN}{idx}.{RESET} {job.get('title', '-')}  {GRAY}[{job.get('type', '-')}]{RESET}")
            print(f"     Objetivo: {target}")
            print(f"     Tiempo:   {elapsed}")
            print(f"     {GRAY}{job.get('command', '')}{RESET}")
        print("-" * 60)
        print(f"{YELLOW}N{RESET}. Detener el ataque numero N")
        print(f"{YELLOW}A{RESET}. Detener todos")
        print(f"{YELLOW}R{RESET}. Refrescar")
        print("0. Volver")

        choice = input("\n--> ").strip().lower()
        if choice in ("0", ""):
            return
        if choice == "r":
            continue
        if choice == "a":
            stopped = repo.stopAll()
            announce(f"Detenidos {stopped} ataque(s).", level="OK", say=False)
            time.sleep(1)
            continue
        if choice.isdigit():
            num = int(choice)
            if 1 <= num <= len(jobs):
                job = jobs[num - 1]
                if repo.stop(job["id"]):
                    announce(f"Ataque detenido: {job.get('title', '-')}.", level="OK", say=False)
                else:
                    announce("No se pudo detener (puede que ya terminara).", level="WARN")
                time.sleep(1)
                continue
        print(f"{RED}Opcion no valida.{RESET}")
        time.sleep(1)
