"""Parte II: criptoanalisis por fuerza bruta sobre DES.

Ejercicios 7 a 11 del Lab 2.

USO (desde la raiz del repo, NO desde Colab):

    python ataque.py

En Windows multiprocessing usa 'spawn', asi que este archivo debe ser un
.py con guard __main__ y las funciones de worker a nivel de modulo. Por eso
no funciona desde un notebook.
"""

import json
import multiprocessing as mp
import platform
import statistics
import time

from des.core import cifrar_bloque, generar_subkeys
from des.padding import a_binario, de_binario


# ====================================================================
# CONFIGURACION
# ====================================================================

N_BITS = 18                  # bits desconocidos de la clave (espacio = 2^N_BITS)
KEY_VERDADERA = b"12345678"  # de aqui salen los bits fijos
BLOQUE = b"Hola sap"         # plaintext conocido (8 bytes)
REPETICIONES = 3             # el enunciado pide al menos 3
WORKERS = [1, 2, 4, 8, 16]   # configuraciones a medir
CHUNK_PARADA = 4096          # cada cuantos candidatos se consulta el Event

# Colocamos la clave verdadera en la ULTIMA posicion del espacio.
#
# Motivo metodologico: si la clave cae en una posicion arbitraria, el tiempo
# hasta encontrarla depende del azar. En paralelo, el worker que la contiene
# puede toparse con ella nada mas empezar su intervalo, produciendo speedups
# absurdos (superlineales) que no miden nada real. Colocandola al final,
# tanto la busqueda secuencial como la paralela recorren el espacio COMPLETO
# y el speedup medido es el verdadero.
POSICION_CLAVE = (1 << N_BITS) - 1


# ====================================================================
# EJERCICIO 7 - CONSTRUCCION DE CLAVES
# ====================================================================
#
# Mapeo que pide el enunciado:
#
#   entero candidato  ->  56 bits efectivos  ->  clave DES de 64 bits
#
# Una clave DES ocupa 64 bits, pero el ultimo bit de cada byte es de
# PARIDAD: PC-1 lo descarta al inicio del key schedule. Quedan 56 bits
# efectivos, y de ahi sale el famoso "DES de 56 bits".
#
# El candidato aporta los N_BITS mas bajos. Los 56 - N_BITS restantes son
# fijos y conocidos por el atacante (es la reduccion controlada del espacio
# que exige el enunciado).

def extraer_bits_efectivos(key):
    """Clave de 8 bytes -> entero de 56 bits (descarta los bits de paridad).

    Los 56 bits efectivos son los 7 bits altos de cada byte, en orden.
    """
    bits = "".join(f"{b:08b}"[:7] for b in key)
    return int(bits, 2)


def construir_key(candidato, bits_fijos, n_bits):
    """Entero candidato -> clave DES de 8 bytes con paridad impar valida.

    1. Junta los bits fijos (parte alta) con el candidato (parte baja).
    2. Parte los 56 bits en 8 grupos de 7.
    3. A cada grupo le anade el bit que deje el byte con un numero IMPAR
       de unos, tal como exige FIPS PUB 46-3.
    """
    valor56 = (bits_fijos << n_bits) | candidato
    bits = f"{valor56:056b}"

    key = bytearray()
    for i in range(0, 56, 7):
        grupo = bits[i:i + 7]
        paridad = "0" if grupo.count("1") % 2 == 1 else "1"
        key.append(int(grupo + paridad, 2))
    return bytes(key)


def paridad_valida(key):
    """True si los 8 bytes tienen paridad impar (autocomprobacion)."""
    return all(bin(b).count("1") % 2 == 1 for b in key)


# ====================================================================
# ADAPTADOR SOBRE EL CIFRADOR DEL LAB 1
# ====================================================================

def des_encrypt_block(key, bloque):
    """8 bytes de clave + 8 de bloque -> 8 bytes cifrados."""
    return de_binario(cifrar_bloque(a_binario(bloque), generar_subkeys(key)))


# ====================================================================
# EJERCICIO 7 - BUSQUEDA EXHAUSTIVA
# ====================================================================

# Estado global del ataque. Con 'spawn' cada proceso hijo reimporta este
# modulo, asi que estas constantes se reconstruyen en cada worker.
BITS_FIJOS = None
PLAINTEXT = None
CIPHERTEXT = None
_EVENTO_PARADA = None


def brute_force_des(plaintext, ciphertext, start, end):
    """Busca en [start, end) la clave que cifra plaintext y da ciphertext.

    Devuelve (candidato, probados). candidato es None si no esta en el rango
    o si otro worker ya la encontro.

    Un candidato K' es correcto si E_K'(P) == C.
    """
    probados = 0
    for candidato in range(start, end):
        # La consulta al Event compartido cuesta IPC, asi que se hace por
        # bloques y no en cada iteracion.
        if _EVENTO_PARADA is not None and probados % CHUNK_PARADA == 0:
            if _EVENTO_PARADA.is_set():
                return None, probados

        key = construir_key(candidato, BITS_FIJOS, N_BITS)
        probados += 1
        if des_encrypt_block(key, plaintext) == ciphertext:
            if _EVENTO_PARADA is not None:
                _EVENTO_PARADA.set()
            return candidato, probados

    return None, probados


def init_worker(bits_fijos, plaintext, ciphertext, evento):
    """Inicializador de cada proceso hijo (compatible con spawn)."""
    global BITS_FIJOS, PLAINTEXT, CIPHERTEXT, _EVENTO_PARADA
    BITS_FIJOS = bits_fijos
    PLAINTEXT = plaintext
    CIPHERTEXT = ciphertext
    _EVENTO_PARADA = evento


def worker(rango):
    """Un worker busca en su intervalo. Debe estar a nivel de modulo."""
    start, end = rango
    return brute_force_des(PLAINTEXT, CIPHERTEXT, start, end)


# ====================================================================
# EJERCICIOS 8 y 9 - EJECUCION
# ====================================================================

def partir_espacio(total, p):
    """Divide [0, total) en p intervalos de tamano aproximadamente igual."""
    tam = total // p
    rangos = []
    for i in range(p):
        inicio = i * tam
        fin = total if i == p - 1 else (i + 1) * tam
        rangos.append((inicio, fin))
    return rangos


def correr_paralelo(p, total, bits_fijos, plaintext, ciphertext):
    """Ejecuta la busqueda con p workers. Devuelve (segundos, clave, probados)."""
    rangos = partir_espacio(total, p)

    with mp.Manager() as manager:
        evento = manager.Event()
        t0 = time.perf_counter()
        with mp.Pool(
            processes=p,
            initializer=init_worker,
            initargs=(bits_fijos, plaintext, ciphertext, evento),
        ) as pool:
            resultados = pool.map(worker, rangos)
        t = time.perf_counter() - t0

    encontrada = None
    probados = 0
    for cand, n in resultados:
        probados += n
        if cand is not None:
            encontrada = cand
    return t, encontrada, probados


# ====================================================================
# INFORME
# ====================================================================

def formato_tiempo(s):
    if s < 60:
        return f"{s:.1f} s"
    if s < 3600:
        return f"{s / 60:.1f} min"
    if s < 86400:
        return f"{s / 3600:.1f} h"
    if s < 86400 * 365:
        return f"{s / 86400:.1f} dias"
    return f"{s / (86400 * 365):,.0f} anos"


def info_cpu():
    modelo = platform.processor() or platform.machine()
    try:
        import psutil
        return modelo, psutil.cpu_count(logical=False), psutil.cpu_count(logical=True)
    except ImportError:
        import os
        return modelo, None, os.cpu_count()


def main():
    total = 1 << N_BITS

    # --- montaje del experimento ------------------------------------
    efectivos = extraer_bits_efectivos(KEY_VERDADERA)
    bits_fijos = efectivos >> N_BITS
    key_real = construir_key(POSICION_CLAVE, bits_fijos, N_BITS)
    ciphertext = des_encrypt_block(key_real, BLOQUE)

    modelo, fisicos, logicos = info_cpu()

    print("=" * 66)
    print("PARTE II - FUERZA BRUTA SOBRE DES")
    print("=" * 66)
    print(f"  CPU              : {modelo}")
    print(f"  Nucleos          : {fisicos or '?'} fisicos, {logicos or '?'} logicos")
    print(f"  Python           : {platform.python_version()} ({platform.system()})")
    print()
    print(f"  Bits desconocidos: n = {N_BITS}")
    print(f"  Espacio          : 2^{N_BITS} = {total:,} candidatos")
    print(f"  Bits fijos       : {bits_fijos} ({56 - N_BITS} bits conocidos)")
    print(f"  Plaintext  P     : {BLOQUE!r} = {BLOQUE.hex().upper()}")
    print(f"  Ciphertext C     : {ciphertext.hex().upper()}")
    print(f"  Clave real       : {key_real.hex().upper()} "
          f"(posicion {POSICION_CLAVE:,} de {total:,})")
    print(f"  Paridad valida   : {paridad_valida(key_real)}")
    print()
    print("  La clave esta al FINAL del espacio: asi toda corrida recorre el")
    print("  espacio completo y el speedup medido no depende del azar.")
    print()

    # --- autocomprobacion del mapeo ---------------------------------
    prueba = bytes.fromhex("133457799BBCDFF1")
    ef = extraer_bits_efectivos(prueba)
    rehecha = construir_key(ef & ((1 << N_BITS) - 1), ef >> N_BITS, N_BITS)
    print(f"  Autotest del mapeo (133457799BBCDFF1): "
          f"{'OK' if rehecha == prueba else 'FALLA'}")
    print()

    resultados = []
    disponibles = [p for p in WORKERS if logicos is None or p <= logicos]

    for p in disponibles:
        tiempos = []
        clave = None
        probados = 0
        for _ in range(REPETICIONES):
            t, clave, probados = correr_paralelo(
                p, total, bits_fijos, BLOQUE, ciphertext
            )
            tiempos.append(t)

        prom = statistics.mean(tiempos)
        resultados.append({
            "workers": p,
            "tiempo_prom": prom,
            "tiempo_min": min(tiempos),
            "tiempos": tiempos,
            "probados": probados,
            "throughput": probados / prom,
            "clave": clave,
        })
        estado = "encontrada" if clave is not None else "NO ENCONTRADA"
        print(f"  p={p:<3} {prom:8.2f} s   {probados / prom:>12,.0f} cand/s   {estado}")

    # --- Ejercicio 10 -----------------------------------------------
    T1 = resultados[0]["tiempo_prom"]
    print()
    print("=" * 66)
    print("EJERCICIO 10 - RENDIMIENTO PARALELO")
    print("=" * 66)
    print(f"  {'Workers':>8} {'Tiempo [s]':>12} {'Probados':>12} "
          f"{'Keys/s':>12} {'Speedup':>9} {'Eficiencia':>11}")
    print("  " + "-" * 68)
    for r in resultados:
        sp = T1 / r["tiempo_prom"]
        ef = sp / r["workers"]
        r["speedup"] = sp
        r["eficiencia"] = ef
        print(f"  {r['workers']:>8} {r['tiempo_prom']:>12.2f} {r['probados']:>12,} "
              f"{r['throughput']:>12,.0f} {sp:>8.2f}x {ef * 100:>10.0f}%")

    # --- Ejercicio 11 -----------------------------------------------
    mejor = max(r["throughput"] for r in resultados)
    print()
    print("=" * 66)
    print("EJERCICIO 11 - EXTRAPOLACION A DES-56")
    print("=" * 66)
    print(f"  Mejor throughput medido: R = {mejor:,.0f} keys/s")
    print()
    for etiqueta, exp in [("Espacio completo 2^56", 56), ("Promedio esperado 2^55", 55)]:
        seg = (2 ** exp) / mejor
        print(f"  {etiqueta}:")
        print(f"    {seg:>22,.0f} s")
        print(f"    {seg / 3600:>22,.0f} h")
        print(f"    {seg / 86400:>22,.0f} dias")
        print(f"    {seg / (86400 * 365):>22,.0f} anos   ({formato_tiempo(seg)})")
        print()

    # --- guardado ---------------------------------------------------
    salida = {
        "cpu": modelo,
        "nucleos_fisicos": fisicos,
        "nucleos_logicos": logicos,
        "n_bits": N_BITS,
        "espacio": total,
        "repeticiones": REPETICIONES,
        "plaintext": BLOQUE.hex(),
        "ciphertext": ciphertext.hex(),
        "key_real": key_real.hex(),
        "posicion_clave": POSICION_CLAVE,
        "resultados": resultados,
        "throughput_max": mejor,
        "extrapolacion_2_56_s": (2 ** 56) / mejor,
        "extrapolacion_2_55_s": (2 ** 55) / mejor,
    }
    with open("resultados_ataque.json", "w", encoding="utf-8") as f:
        json.dump(salida, f, indent=2)
    print("  Resultados guardados en resultados_ataque.json")

    # --- graficas ---------------------------------------------------
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        ws = [r["workers"] for r in resultados]

        fig, ax = plt.subplots(figsize=(6, 4))
        ax.plot(ws, [r["throughput"] for r in resultados], "o-")
        ax.set_xlabel("Workers")
        ax.set_ylabel("Keys/s")
        ax.set_title("Workers vs Throughput")
        ax.grid(True, alpha=0.3)
        fig.tight_layout()
        fig.savefig("grafica_throughput.png", dpi=150)

        fig, ax = plt.subplots(figsize=(6, 4))
        ax.plot(ws, [r["speedup"] for r in resultados], "o-", label="Medido")
        ax.plot(ws, ws, "--", color="gray", label="Ideal (lineal)")
        ax.set_xlabel("Workers")
        ax.set_ylabel("Speedup")
        ax.set_title("Workers vs Speedup")
        ax.legend()
        ax.grid(True, alpha=0.3)
        fig.tight_layout()
        fig.savefig("grafica_speedup.png", dpi=150)

        print("  Graficas: grafica_throughput.png, grafica_speedup.png")
    except ImportError:
        print("  (matplotlib no instalado: pip install matplotlib para las graficas)")


if __name__ == "__main__":
    main()
