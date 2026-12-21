"""Capa lateral asíncrona de auditoría del Protocolo NutriPlace v1.0.

Desacopla el despacho de eventos del Registro B respecto de la respuesta
clínica: `despachar()` encola y retorna sin esperar la escritura en el
registro; un hilo trabajador consume la cola y añade cada evento al carril de
auditoría.

Disyuntor en modo cerrado (fail-closed):
- Si el nodo de registro deja de confirmar escrituras por más de
  `tiempo_max_sin_confirmacion` segundos, o
- si la cola supera `tamano_cola_max`,
el despacho se rechaza con `AuditoriaNoDisponible` («auditoría no
disponible») en lugar de aceptar eventos sin registro.

Los errores del hilo trabajador se propagan de forma obligatoria:
`esperar()` y `cerrar()` relanzan el fallo mediante
`_revisar_error_worker`. La cola en memoria es solo para demostración; en
producción la cola es durable.
"""

import queue
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


class AuditoriaNoDisponible(RuntimeError):
    """El registro de auditoría no está disponible; se rechaza el despacho."""


class _Trabajador(threading.Thread):
    """Hilo trabajador que despacha eventos encolados al carril de auditoría."""

    def __init__(self, sidecar):
        super().__init__(daemon=True, name="auditoria-sidecar")
        self._sidecar = sidecar

    def run(self):
        cola = self._sidecar.cola
        while True:
            item = cola.get()
            try:
                if item is None:
                    return
                self._sidecar.carril.append(item)
                self._sidecar._registrar_confirmacion()
            except Exception as exc:  # noqa: BLE001
                self._sidecar._registrar_error(exc)
            finally:
                cola.task_done()


class SidecarAuditoria:
    """Capa lateral desacoplada con cola acotada y disyuntor en modo cerrado."""

    def __init__(
        self,
        carril,
        *,
        tamano_cola_max=1000,
        tiempo_max_sin_confirmacion=5.0,
        reloj=None,
        sonda_nodo=None,
    ):
        if (
            not isinstance(tamano_cola_max, int)
            or isinstance(tamano_cola_max, bool)
            or tamano_cola_max < 1
        ):
            raise ValueError("tamano_cola_max debe ser un entero mayor o igual que 1")
        if (
            isinstance(tiempo_max_sin_confirmacion, bool)
            or not isinstance(tiempo_max_sin_confirmacion, (int, float))
            or tiempo_max_sin_confirmacion <= 0
        ):
            raise ValueError(
                "tiempo_max_sin_confirmacion debe ser un número mayor que 0"
            )
        self.carril = carril
        self.tamano_cola_max = tamano_cola_max
        self.tiempo_max_sin_confirmacion = float(tiempo_max_sin_confirmacion)
        self.reloj = reloj or time.monotonic
        self.sonda_nodo = sonda_nodo
        self.cola = queue.Queue(maxsize=tamano_cola_max)
        self._lock = threading.Lock()
        self._cerrado = False
        self._error_worker = None
        self._ultima_confirmacion = self.reloj()
        self._manifiesto = None
        self._trabajador = _Trabajador(self)
        self._trabajador.start()

    # ------------------------------------------------------------------
    # Estado interno compartido con el hilo trabajador
    # ------------------------------------------------------------------

    def _registrar_confirmacion(self):
        with self._lock:
            self._ultima_confirmacion = self.reloj()

    def _registrar_error(self, exc):
        with self._lock:
            if self._error_worker is None:
                self._error_worker = exc

    def _verificar_disponibilidad_bloqueado(self):
        """Verifica el disyuntor; el llamador debe tener tomado el cerrojo interno.

        Mantener la comprobación bajo el mismo cerrojo que el encolado impide
        que un despacho aceptado tras el cierre quede sin escribirse.
        """
        if self._cerrado:
            raise AuditoriaNoDisponible(
                "auditoría no disponible: la capa lateral está cerrada"
            )
        error = self._error_worker
        ultima = self._ultima_confirmacion
        ahora = self.reloj()
        if error is not None:
            raise AuditoriaNoDisponible(
                "auditoría no disponible: el hilo trabajador falló (%s)" % error
            ) from error
        if self.cola.qsize() >= self.tamano_cola_max:
            raise AuditoriaNoDisponible(
                "auditoría no disponible: la cola de eventos superó su tamaño máximo (%d)"
                % self.tamano_cola_max
            )
        transcurrido = ahora - ultima
        if transcurrido > self.tiempo_max_sin_confirmacion:
            # Sonda opcional de salud: solo un nodo que confirme salud
            # restablece el disyuntor; en caso contrario se rechaza.
            nodo_sano = False
            if self.sonda_nodo is not None:
                try:
                    nodo_sano = bool(self.sonda_nodo())
                except Exception:  # noqa: BLE001
                    nodo_sano = False
            if nodo_sano:
                self._ultima_confirmacion = ahora
            else:
                raise AuditoriaNoDisponible(
                    "auditoría no disponible: el nodo de registro no confirma "
                    "escrituras desde hace %.3f s (máximo %.3f s)"
                    % (transcurrido, self.tiempo_max_sin_confirmacion)
                )

    def _verificar_disponibilidad(self):
        with self._lock:
            self._verificar_disponibilidad_bloqueado()

    # ------------------------------------------------------------------
    # API pública
    # ------------------------------------------------------------------

    def despachar(self, evento):
        """Encola un evento sin bloquear la respuesta clínica.

        Si el disyuntor en modo cerrado detecta saturación de la cola o falta
        de confirmación del nodo de registro, rechaza el despacho con
        `AuditoriaNoDisponible` en lugar de aceptar un evento sin registro.
        """
        if not isinstance(evento, dict):
            raise TypeError("el evento a despachar debe ser un diccionario")
        # Comprobación y encolado son atómicos frente al cierre: si el cierre
        # gana el cerrojo, este despacho se rechaza de forma explícita; si el
        # despacho lo gana, el evento queda en cola antes del cierre y el
        # cierre espera a que el trabajador lo escriba.
        with self._lock:
            self._verificar_disponibilidad_bloqueado()
            try:
                self.cola.put_nowait(evento)
            except queue.Full as exc:
                raise AuditoriaNoDisponible(
                    "auditoría no disponible: la cola de eventos superó su tamaño máximo (%d)"
                    % self.tamano_cola_max
                ) from exc

    def _revisar_error_worker(self):
        with self._lock:
            error = self._error_worker
        if error is not None:
            raise RuntimeError(
                "auditoría no disponible: fallo del hilo trabajador al escribir "
                "en el registro: %s" % error
            ) from error

    def esperar(self):
        """Espera a que la cola se vacíe y relanza cualquier fallo del hilo."""
        self.cola.join()
        self._revisar_error_worker()

    def cerrar(self):
        """Vacía la cola, detiene el hilo, cierra el carril y relanza fallos del hilo."""
        with self._lock:
            ya_cerrado = self._cerrado
            self._cerrado = True
        if not ya_cerrado:
            # Ningún despacho puede encolar después de fijar el estado cerrado;
            # los aceptados antes ya están en cola y se vacían antes del centinela.
            self.cola.join()
            self.cola.put(None)
            self._trabajador.join(timeout=10)
            if self._trabajador.is_alive():
                raise RuntimeError(
                    "auditoría no disponible: el hilo trabajador no terminó a tiempo"
                )
        with self._lock:
            error = self._error_worker
        if not ya_cerrado:
            try:
                self._manifiesto = self.carril.cerrar()
            except Exception:
                if error is None:
                    raise
        self._revisar_error_worker()
        return self._manifiesto
