"""Tests automaticos del Lab 2: padding PKCS#7, ECB, CBC y fuerza bruta.

Cubre las cinco areas exigidas en la seccion "Required Tests" del enunciado.

CORRER CON PYTEST (desde la raiz del repo):

    python -m pytest tests/test_lab2.py -v

CORRER EN COLAB (una sola celda, tras clonar y hacer %cd lib_des):

    !python tests/test_lab2.py

Los tests del Lab 1 (vectores oficiales de DES, round trips de bloque) estan
en tests/test_des.py y tests/test_padding.py.
"""

import os
import sys

try:
    RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
except NameError:
    RAIZ = os.getcwd()          # en un notebook no existe __file__
sys.path.insert(0, RAIZ)

from modes import (
    des_cbc_decrypt,
    des_cbc_encrypt,
    des_ecb_decrypt,
    des_ecb_encrypt,
    des_encrypt_block,
    pkcs7_pad,
    pkcs7_unpad,
    xor_bytes,
)

KEY = b"12345678"
IV = b"00000000"


# =====================================================================
# 1. PADDING: unpad(pad(M)) == M
# =====================================================================

def test_padding_ida_y_vuelta():
    """Round trip para mensajes de longitudes variadas."""
    for longitud in range(0, 40):
        mensaje = b"x" * longitud
        assert pkcs7_unpad(pkcs7_pad(mensaje)) == mensaje


def test_padding_ida_y_vuelta_aleatorio():
    for i in range(200):
        mensaje = os.urandom(i % 50)
        assert pkcs7_unpad(pkcs7_pad(mensaje)) == mensaje


def test_padding_completa_el_bloque():
    """La salida siempre es multiplo de 8 bytes."""
    for longitud in range(0, 40):
        assert len(pkcs7_pad(b"x" * longitud)) % 8 == 0


def test_padding_anade_bloque_entero_si_ya_es_multiplo():
    """Un mensaje de 8 bytes crece a 16, no se queda en 8.

    Sin esta regla seria imposible distinguir relleno de datos reales.
    """
    assert len(pkcs7_pad(b"12345678")) == 16
    assert len(pkcs7_pad(b"A" * 16)) == 24
    assert pkcs7_pad(b"12345678")[8:] == bytes([8] * 8)


def test_padding_ejemplo_del_enunciado():
    """41 42 43 44 45 -> 41 42 43 44 45 03 03 03"""
    entrada = bytes.fromhex("4142434445")
    assert pkcs7_pad(entrada) == bytes.fromhex("4142434445030303")


def test_padding_block_size_configurable():
    assert len(pkcs7_pad(b"abc", 16)) == 16
    assert pkcs7_unpad(pkcs7_pad(b"abc", 16), 16) == b"abc"


# =====================================================================
# 2. PADDING INVALIDO: debe rechazarse
# =====================================================================

def _rechaza(datos, block_size=8):
    """True si pkcs7_unpad lanza ValueError sobre estos datos."""
    try:
        pkcs7_unpad(datos, block_size)
        return False
    except ValueError:
        return True


def test_rechaza_ultimo_byte_fuera_de_rango():
    # 0x38 = 56, imposible con bloques de 8
    assert _rechaza(b"12345678")


def test_rechaza_ultimo_byte_cero():
    assert _rechaza(bytes([1, 2, 3, 4, 5, 6, 7, 0]))


def test_rechaza_bytes_de_relleno_distintos():
    # dice que hay 3 bytes de padding, pero no son los tres iguales
    assert _rechaza(bytes([1, 2, 3, 4, 5, 3, 9, 3]))


def test_rechaza_longitud_no_multiplo_de_bloque():
    assert _rechaza(b"12345")


def test_rechaza_entrada_vacia():
    assert _rechaza(b"")


# =====================================================================
# 3. ECB: round trip
# =====================================================================

def test_ecb_ida_y_vuelta():
    mensajes = [b"", b"a", b"Hola sapo", b"12345678", b"A" * 24,
                b"un mensaje bastante mas largo con varios bloques"]
    for m in mensajes:
        assert des_ecb_decrypt(KEY, des_ecb_encrypt(KEY, m)) == m


def test_ecb_ida_y_vuelta_aleatorio():
    for i in range(100):
        m = os.urandom(i % 50)
        assert des_ecb_decrypt(KEY, des_ecb_encrypt(KEY, m)) == m


def test_ecb_salida_multiplo_de_bloque():
    for i in range(30):
        assert len(des_ecb_encrypt(KEY, b"x" * i)) % 8 == 0


def test_ecb_revela_bloques_repetidos():
    """La debilidad de ECB: bloques de plaintext iguales -> ciphertext igual.

    Este es el resultado del Ejercicio 4.
    """
    c = des_ecb_encrypt(KEY, b"HolacomoHolacomo")
    assert c[0:8] == c[8:16]


def test_ecb_es_determinista():
    m = b"mensaje de prueba"
    assert des_ecb_encrypt(KEY, m) == des_ecb_encrypt(KEY, m)


# =====================================================================
# 4. CBC: round trip
# =====================================================================

def test_cbc_ida_y_vuelta():
    mensajes = [b"", b"a", b"Hola sapo", b"12345678", b"A" * 24,
                b"un mensaje bastante mas largo con varios bloques"]
    for m in mensajes:
        assert des_cbc_decrypt(KEY, des_cbc_encrypt(KEY, m, IV), IV) == m


def test_cbc_ida_y_vuelta_aleatorio():
    for i in range(100):
        m = os.urandom(i % 50)
        iv = os.urandom(8)
        assert des_cbc_decrypt(KEY, des_cbc_encrypt(KEY, m, iv), iv) == m


def test_cbc_oculta_bloques_repetidos():
    """CBC corrige la debilidad de ECB gracias al encadenamiento."""
    c = des_cbc_encrypt(KEY, b"HolacomoHolacomo", IV)
    assert c[0:8] != c[8:16]


def test_cbc_difiere_de_ecb():
    m = b"HolacomoHolacomo"
    assert des_cbc_encrypt(KEY, m, IV) != des_ecb_encrypt(KEY, m)


def test_cbc_rechaza_iv_de_longitud_incorrecta():
    for iv_malo in [b"", b"corto", b"demasiado largo"]:
        try:
            des_cbc_encrypt(KEY, b"hola", iv_malo)
            assert False, f"deberia rechazar iv de {len(iv_malo)} bytes"
        except ValueError:
            pass


# =====================================================================
# 5. IVs DISTINTOS -> CIPHERTEXTS DISTINTOS
# =====================================================================

def test_dos_ivs_distintos_dan_ciphertexts_distintos():
    """Ejercicio 5: mismo K y mismo P, IVs distintos."""
    m = b"HolacomoHolacomo"
    c1 = des_cbc_encrypt(KEY, m, b"00000000")
    c2 = des_cbc_encrypt(KEY, m, b"00000001")
    assert c1 != c2


def test_ivs_aleatorios_dan_ciphertexts_distintos():
    m = b"mensaje de prueba"
    vistos = set()
    for _ in range(50):
        vistos.add(des_cbc_encrypt(KEY, m, os.urandom(8)))
    assert len(vistos) == 50


def test_un_bit_de_iv_cambia_todo_el_ciphertext():
    """Un bit del IV cascadea por toda la cadena, no solo al primer bloque."""
    m = b"HolacomoHolacomo"
    c1 = des_cbc_encrypt(KEY, m, b"00000000")
    c2 = des_cbc_encrypt(KEY, m, b"00000001")
    distintos = sum(bin(a ^ b).count("1") for a, b in zip(c1, c2))
    # se espera alrededor del 50 % de los bits
    assert 0.3 < distintos / (len(c1) * 8) < 0.7


def test_cbc_con_iv_equivocado_solo_corrompe_el_primer_bloque():
    m = b"Bloque01Bloque02Bloque03"
    c = des_cbc_encrypt(KEY, m, IV)
    recuperado = des_cbc_decrypt(KEY, c, b"XXXXXXXX")
    assert recuperado[8:] == m[8:]     # del segundo bloque en adelante, intacto
    assert recuperado[:8] != m[:8]     # el primero, corrupto


# =====================================================================
# 6. FUERZA BRUTA: recuperacion de la clave
# =====================================================================
#
# Se usa un espacio muy pequeno (2^10 = 1024 candidatos) para que el test
# termine en segundos, como pide el enunciado.

import ataque


def _preparar_ataque(n_bits):
    """Monta un ataque pequeno y devuelve (P, C, total, candidato_real)."""
    efectivos = ataque.extraer_bits_efectivos(b"12345678")
    bits_fijos = efectivos >> n_bits
    candidato_real = (1 << n_bits) - 1
    key_real = ataque.construir_key(candidato_real, bits_fijos, n_bits)

    plaintext = b"Hola sap"
    ciphertext = des_encrypt_block(key_real, plaintext)

    # brute_force_des lee estos globales del modulo
    ataque.N_BITS = n_bits
    ataque.BITS_FIJOS = bits_fijos
    ataque._EVENTO_PARADA = None

    return plaintext, ciphertext, (1 << n_bits), candidato_real


def test_construir_key_genera_paridad_impar():
    """Todo byte de una clave DES valida tiene un numero impar de unos."""
    efectivos = ataque.extraer_bits_efectivos(b"12345678")
    for candidato in range(0, 500):
        key = ataque.construir_key(candidato, efectivos >> 10, 10)
        assert len(key) == 8
        assert ataque.paridad_valida(key)


def test_mapeo_entero_a_clave_es_reversible():
    """Extraer los 56 bits efectivos y reconstruir devuelve la misma clave."""
    for hexkey in ["133457799BBCDFF1", "0101010101010101", "7CA110454A1A6E57"]:
        original = bytes.fromhex(hexkey)
        ef = ataque.extraer_bits_efectivos(original)
        rehecha = ataque.construir_key(ef & 0x3FF, ef >> 10, 10)
        assert rehecha == original


def test_fuerza_bruta_recupera_la_clave():
    """Ejercicio 7: la busqueda exhaustiva encuentra la clave."""
    p, c, total, esperado = _preparar_ataque(10)
    encontrado, probados = ataque.brute_force_des(p, c, 0, total)
    assert encontrado == esperado
    assert probados <= total


def test_fuerza_bruta_no_encuentra_fuera_del_rango():
    """Si la clave no esta en [start, end), devuelve None."""
    p, c, total, esperado = _preparar_ataque(10)
    encontrado, _ = ataque.brute_force_des(p, c, 0, esperado)
    assert encontrado is None


def test_fuerza_bruta_encuentra_en_subrango():
    """Los rangos parciales son la base del reparto entre workers."""
    p, c, total, esperado = _preparar_ataque(10)
    encontrado, _ = ataque.brute_force_des(p, c, esperado - 10, total)
    assert encontrado == esperado


def test_la_clave_encontrada_cifra_correctamente():
    """La verificacion real: E_K'(P) == C."""
    p, c, total, esperado = _preparar_ataque(10)
    encontrado, _ = ataque.brute_force_des(p, c, 0, total)
    key = ataque.construir_key(encontrado, ataque.BITS_FIJOS, ataque.N_BITS)
    assert des_encrypt_block(key, p) == c


def test_particion_del_espacio_es_completa():
    """Los intervalos cubren [0, N) sin huecos ni solapes."""
    for p in (1, 2, 3, 4, 8, 16):
        rangos = ataque.partir_espacio(1024, p)
        assert len(rangos) == p
        assert rangos[0][0] == 0
        assert rangos[-1][1] == 1024
        for (_, fin), (inicio, _) in zip(rangos, rangos[1:]):
            assert fin == inicio


# =====================================================================
# EXTRA: utilidades
# =====================================================================

def test_xor_bytes_propiedades():
    for _ in range(100):
        a, b = os.urandom(8), os.urandom(8)
        assert xor_bytes(a, a) == b"\x00" * 8          # a XOR a = 0
        assert xor_bytes(xor_bytes(a, b), b) == a      # involutivo


def test_xor_bytes_rechaza_longitudes_distintas():
    try:
        xor_bytes(b"abc", b"abcd")
        assert False, "deberia rechazar longitudes distintas"
    except ValueError:
        pass


# =====================================================================
# EJECUCION SIN PYTEST (para Colab)
# =====================================================================

def main():
    """Corre todos los tests e imprime un resumen. Util en Colab."""
    tests = [(n, o) for n, o in sorted(globals().items())
             if n.startswith("test_") and callable(o)]

    print(f"Ejecutando {len(tests)} tests del Lab 2\n")
    fallos = []
    for nombre, funcion in tests:
        try:
            funcion()
            print(f"  PASA   {nombre}")
        except Exception as e:
            fallos.append((nombre, e))
            print(f"  FALLA  {nombre}: {type(e).__name__}: {e}")

    print()
    print("-" * 60)
    if fallos:
        print(f"  {len(tests) - len(fallos)} pasan, {len(fallos)} FALLAN")
        for nombre, e in fallos:
            print(f"    - {nombre}")
        return 1
    print(f"  LOS {len(tests)} TESTS PASAN")
    return 0


if __name__ == "__main__":
    main()
