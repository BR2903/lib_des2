"""Modos de operacion para DES: PKCS#7, ECB y CBC.

Lab 2 de Cryptography - Yachay Tech University, ECMC.

Construido sobre el cifrador de bloque del Lab 1 (paquete des/), que no se
modifica. Este modulo trabaja siempre con bytes: las cadenas de bits del
Lab 1 quedan encapsuladas en des_encrypt_block / des_decrypt_block.

Uso:
    from modes import des_ecb_encrypt, des_cbc_encrypt

    c = des_cbc_encrypt(b"12345678", b"Hola sapo", b"00000000")
"""

from des.core import cifrar_bloque, descifrar_bloque, generar_subkeys
from des.padding import a_binario, de_binario


BLOCK_SIZE = 8   # DES opera sobre bloques de 64 bits = 8 bytes


# ====================================================================
# UTILIDADES
# ====================================================================

def xor_bytes(a, b):
    """XOR byte a byte de dos secuencias de la misma longitud."""
    if len(a) != len(b):
        raise ValueError(
            f"a y b deben tener la misma longitud, llegaron {len(a)} y {len(b)}"
        )
    resultado = []
    for i in range(len(a)):
        resultado.append(a[i] ^ b[i])
    return bytes(resultado)


# ====================================================================
# ADAPTADOR SOBRE EL CIFRADOR DEL LAB 1
# ====================================================================
#
# El nucleo del Lab 1 trabaja con cadenas de '0' y '1'. Estas dos funciones
# traducen a bytes en ambos sentidos, de modo que ECB y CBC nunca vean la
# representacion interna.

def des_encrypt_block(key, bloque):
    """Cifra un bloque. key y bloque son de 8 bytes; devuelve 8 bytes."""
    subkeys = generar_subkeys(key)
    bits = a_binario(bloque)
    cifrado = cifrar_bloque(bits, subkeys)
    return de_binario(cifrado)


def des_decrypt_block(key, bloque):
    """Descifra un bloque. key y bloque son de 8 bytes; devuelve 8 bytes."""
    subkeys = generar_subkeys(key)
    bits = a_binario(bloque)
    descifrado = descifrar_bloque(bits, subkeys)
    return de_binario(descifrado)


# ====================================================================
# EJERCICIO 1 - PADDING PKCS#7
# ====================================================================

def pkcs7_pad(data, block_size=BLOCK_SIZE):
    """Rellena hasta el siguiente multiplo de block_size.

    Si faltan p bytes, anade p copias del byte de valor p. Cuando los datos
    ya miden un multiplo exacto del bloque, anade un bloque ENTERO de
    relleno: sin eso seria imposible distinguir relleno de datos reales al
    quitarlo.
    """
    faltantes = block_size - (len(data) % block_size)
    relleno = bytes([faltantes] * faltantes)
    return data + relleno


def pkcs7_unpad(data, block_size=BLOCK_SIZE):
    """Quita el padding PKCS#7, rechazando el que sea invalido."""
    if len(data) == 0:
        raise ValueError("no hay datos que despadear")
    if len(data) % block_size != 0:
        raise ValueError(
            f"la longitud debe ser multiplo de {block_size}, llegaron {len(data)}"
        )
    n = data[-1]
    if n < 1 or n > block_size:
        raise ValueError(f"padding invalido: el ultimo byte vale {n}")
    if data[-n:] != bytes([n] * n):
        raise ValueError("padding invalido: los ultimos bytes no son todos iguales")
    return data[:-n]


# ====================================================================
# EJERCICIO 2 - MODO ECB
# ====================================================================
#
#   C_i = E_K(P_i)        P_i = D_K(C_i)
#
# Cada bloque se cifra de forma independiente. Consecuencia: bloques de
# plaintext identicos producen ciphertext identico, y los patrones del
# mensaje sobreviven al cifrado.

def des_ecb_encrypt(key, plaintext):
    """Cifra un mensaje de longitud arbitraria en ECB. Aplica padding."""
    datos = pkcs7_pad(plaintext)
    salida = []
    for i in range(0, len(datos), BLOCK_SIZE):
        salida.append(des_encrypt_block(key, datos[i:i + BLOCK_SIZE]))
    return b"".join(salida)


def des_ecb_decrypt(key, ciphertext):
    """Descifra en ECB. Quita y valida el padding."""
    salida = []
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        salida.append(des_decrypt_block(key, ciphertext[i:i + BLOCK_SIZE]))
    return pkcs7_unpad(b"".join(salida))


# ====================================================================
# EJERCICIO 3 - MODO CBC
# ====================================================================
#
#   C_0 = IV        C_i = E_K(P_i XOR C_{i-1})
#                   P_i = D_K(C_i) XOR C_{i-1}
#
# El encadenamiento rompe el patron de ECB: dos bloques de plaintext
# iguales entran distintos al cifrador y salen distintos.

def des_cbc_encrypt(key, plaintext, iv):
    """Cifra en CBC. El iv debe ser de 8 bytes."""
    if len(iv) != BLOCK_SIZE:
        raise ValueError(f"el iv debe ser de {BLOCK_SIZE} bytes, llegaron {len(iv)}")

    datos = pkcs7_pad(plaintext)
    salida = []
    prev = iv
    for i in range(0, len(datos), BLOCK_SIZE):
        bloque = xor_bytes(datos[i:i + BLOCK_SIZE], prev)
        prev = des_encrypt_block(key, bloque)
        salida.append(prev)
    return b"".join(salida)


def des_cbc_decrypt(key, ciphertext, iv):
    """Descifra en CBC. El iv debe ser de 8 bytes.

    Nota: prev guarda el bloque CIFRADO, no el plaintext recuperado. Es lo
    que exige P_i = D_K(C_i) XOR C_{i-1}, y el error mas comun aqui es
    encadenar con el plaintext.
    """
    if len(iv) != BLOCK_SIZE:
        raise ValueError(f"el iv debe ser de {BLOCK_SIZE} bytes, llegaron {len(iv)}")

    salida = []
    prev = iv
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        bloque = ciphertext[i:i + BLOCK_SIZE]
        salida.append(xor_bytes(des_decrypt_block(key, bloque), prev))
        prev = bloque
    return pkcs7_unpad(b"".join(salida))


# ====================================================================
# AUXILIAR PARA LOS EXPERIMENTOS
# ====================================================================

def partir_bloques(datos, tam=BLOCK_SIZE):
    """Parte una secuencia de bytes en trozos de 'tam'.

    Se llama asi y no a_bloques para no colisionar con la funcion del
    mismo nombre en des.padding, que parte CADENAS DE BITS en bloques
    de 64 caracteres.
    """
    return [datos[i:i + tam] for i in range(0, len(datos), tam)]
