"""Implementacion de DES desde la especificacion (FIPS PUB 46-3).

Uso basico:

    from des import cifrar_mensaje, descifrar_mensaje

    c = cifrar_mensaje("hola mundo", "holacomo")
    print(descifrar_mensaje(c, "holacomo"))

MODO DE OPERACION: cifrar_mensaje procesa los bloques de forma independiente,
es decir en modo ECB. Bloques de plaintext identicos producen ciphertext
identico, asi que los patrones del mensaje sobreviven al cifrado.

Esta capa de mensaje corresponde al Lab 1. Para el Lab 2, los modos de
operacion se implementaron aparte en modes.py (PKCS#7, ECB y CBC) sobre las
funciones de bloque de este paquete, con una API orientada a bytes:

    from modes import des_ecb_encrypt, des_cbc_encrypt

CODIFICACION: cifrar_mensaje trabaja con str y codifica en UTF-8. Un caracter
fuera de ASCII ocupa mas de un byte, de modo que una clave de 8 caracteres
puede no ser una clave de 8 bytes. Para datos binarios arbitrarios, usar
modes.py, que opera directamente sobre bytes.
"""

from .core import (
    permutar,
    rotar,
    xor,
    generar_subkeys,
    sustituir,
    funcion_f,
    procesar_bloque,
    cifrar_bloque,
    descifrar_bloque,
)
from .padding import (
    aplicar_padding,
    quitar_padding,
    a_binario,
    de_binario,
    a_bloques,
    de_bloques,
)

# API publica del paquete. Lo que no esta aqui es interno y puede cambiar.
__all__ = [
    # capa de mensaje
    "cifrar_mensaje",
    "descifrar_mensaje",
    # capa de bloque
    "generar_subkeys",
    "cifrar_bloque",
    "descifrar_bloque",
    # padding y conversiones
    "aplicar_padding",
    "quitar_padding",
    "a_binario",
    "de_binario",
    "a_bloques",
    "de_bloques",
]

BYTES_CLAVE = 8


def _clave_a_bytes(key):
    """str -> bytes de la clave, validando la longitud en bytes.

    La validacion se hace aqui y no en generar_subkeys porque quien llama
    escribio una cadena de caracteres: un error que hable de bytes cuando el
    usuario conto caracteres resulta confuso. 'holacoññ' son 8 caracteres
    pero 10 bytes en UTF-8.
    """
    datos = key.encode("utf-8")
    if len(datos) != BYTES_CLAVE:
        if len(key) == len(datos):
            raise ValueError(
                f"la clave debe tener {BYTES_CLAVE} caracteres, llegaron {len(key)}"
            )
        raise ValueError(
            f"la clave debe ocupar {BYTES_CLAVE} bytes; '{key}' tiene "
            f"{len(key)} caracteres pero ocupa {len(datos)} bytes en UTF-8 "
            f"(los caracteres fuera de ASCII ocupan mas de un byte)"
        )
    return datos


def cifrar_mensaje(texto, key):
    """texto (str) + key (str de 8 bytes) -> ciphertext (bytes).

    El resultado son bytes arbitrarios: no es texto y no debe decodificarse.
    Para mostrarlo o guardarlo, usar .hex() o base64.
    """
    subkeys = generar_subkeys(_clave_a_bytes(key))

    datos = aplicar_padding(texto.encode("utf-8"))
    bits = a_binario(datos)

    salida = []
    for bloque in a_bloques(bits):
        salida.append(cifrar_bloque(bloque, subkeys))

    return de_binario(de_bloques(salida))


def descifrar_mensaje(cifrado, key):
    """ciphertext (bytes) + key (str de 8 bytes) -> texto (str).

    Lanza ValueError si el padding resultante no es valido, lo que en la
    practica significa que la clave es incorrecta o los datos estan corruptos.

    ADVERTENCIA: esta comprobacion no es autenticacion. Con una clave
    incorrecta el padding resulta valido por azar aproximadamente 1 de cada
    256 veces; en ese caso la excepcion que sale es UnicodeDecodeError, no
    ValueError, porque los bytes recuperados no forman texto UTF-8 valido.
    Que el padding sea valido tampoco garantiza que los datos no hayan sido
    manipulados.
    """
    subkeys = generar_subkeys(_clave_a_bytes(key))

    bits = a_binario(cifrado)

    salida = []
    for bloque in a_bloques(bits):
        salida.append(descifrar_bloque(bloque, subkeys))

    datos = de_binario(de_bloques(salida))
    return quitar_padding(datos).decode("utf-8")