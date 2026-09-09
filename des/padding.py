"""Padding PKCS#5 y conversiones entre bytes y cadenas de bits.

El nucleo de DES (core.py) trabaja con cadenas de caracteres '0' y '1'.
Este modulo es la frontera con el mundo de los bytes.

NOTA: a_bloques parte CADENAS DE BITS en bloques de 64 caracteres, no bytes
en trozos de 8. Para partir bytes, modes.partir_bloques.
"""

BLOQUE_BYTES = 8
BLOQUE_BITS = 64


def aplicar_padding(datos):
    """Rellena hasta el siguiente multiplo de 8 bytes (PKCS#5).

    Si el mensaje ya mide un multiplo exacto, anade un bloque ENTERO de
    relleno: sin eso seria imposible distinguir relleno de datos reales.
    """
    faltantes = BLOQUE_BYTES - (len(datos) % BLOQUE_BYTES)
    relleno = bytes([faltantes] * faltantes)
    return datos + relleno


def quitar_padding(datos):
    """Quita el padding PKCS#5, rechazando el que sea invalido."""
    if len(datos) == 0:
        raise ValueError("no hay datos que despadear")
    if len(datos) % BLOQUE_BYTES != 0:
        raise ValueError(f"la longitud debe ser multiplo de {BLOQUE_BYTES}, llegaron {len(datos)}")
    n = datos[-1]
    if n < 1 or n > BLOQUE_BYTES:
        raise ValueError(f"padding invalido: el ultimo byte vale {n}")
    if datos[-n:] != bytes([n] * n):
        raise ValueError("padding invalido: los ultimos bytes no son todos iguales")
    return datos[:-n]


def a_binario(datos):
    """bytes -> cadena de '0' y '1' (8 caracteres por byte)."""
    bina = []
    for i in datos:
        parte = f"{i:08b}"
        bina.append(parte)
    return "".join(bina)


def de_binario(cadena):
    """cadena de bits -> bytes. La longitud debe ser multiplo de 8."""
    if len(cadena) % 8 != 0:
        raise ValueError(f"la cadena debe tener un multiplo de 8 bits, llegaron {len(cadena)}")
    numeros = []
    for inicio in range(0, len(cadena), 8):
        parte = cadena[inicio:inicio + 8]
        numeros.append(int(parte, 2))
    return bytes(numeros)


def a_bloques(cadena):
    """Parte una cadena de BITS en bloques de 64 caracteres."""
    bloques = []
    for inicio in range(0, len(cadena), BLOQUE_BITS):
        bloque = cadena[inicio:inicio + BLOQUE_BITS]
        bloques.append(bloque)
    return bloques


def de_bloques(bloques):
    """Une una lista de bloques de bits en una sola cadena."""
    return "".join(bloques)