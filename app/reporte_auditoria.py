"""
ReportAudit — lógica de negocio del servicio de reportes de auditoría.

Busca los reportes de un cliente en la base de datos, los convierte a PDF
y notifica al cliente. En producción desde hace 18 meses; nadie lo ha
revisado desde entonces.

Punto de partida del Laboratorio 1 de Calidad de Software: este módulo
contiene problemas reales de seguridad, sembrados a propósito, que el
estudiante debe encontrar (primero a mano y luego con herramientas) y
corregir. No uses este código como ejemplo de cómo hacer las cosas.
"""

import hashlib
import os
import sqlite3

import yaml

# --- Configuración "temporal" mientras se decide el gestor de secretos ---
NOTIFICATION_API_KEY = "Rq7Hx2Lm9Xc4Vb8Nz1Kd6Fs3Tg5Wy0Pj2Re4UaBt"
SMTP_PASSWORD = "R3port2024!Audit"

RUTA_DB = os.path.join(os.path.dirname(__file__), "..", "reportes.db")


def cargar_configuracion(ruta_config):
    """Carga la configuración del servicio desde un archivo YAML."""
    with open(ruta_config, "r", encoding="utf-8") as f:
        # Ajuste hecho al actualizar a PyYAML 6: "yaml.load(f)" a secas
        # empezó a fallar con TypeError y se añadió el Loader para que
        # volviera a funcionar.
        config = yaml.safe_load(f)
    return config


def buscar_reportes_cliente(nombre_cliente, ruta_db=RUTA_DB):
    """Devuelve todos los reportes asociados a un cliente."""
    conexion = sqlite3.connect(ruta_db)
    cursor = conexion.cursor()
    query = "SELECT * FROM reportes WHERE cliente = ?"
    cursor.execute(query, (nombre_cliente,))
    resultados = cursor.fetchall()
    conexion.close()
    return resultados


import re
import subprocess


from string import ascii_letters, digits


INICIO_PERMITIDO = ascii_letters + digits + "_"
CARACTERES_PERMITIDOS = INICIO_PERMITIDO + ".-"


def convertir_a_pdf(nombre_archivo):
    if not nombre_archivo or not nombre_archivo.endswith(".html"):
        raise ValueError("Nombre de archivo no válido")

    if nombre_archivo[0] not in INICIO_PERMITIDO:
        raise ValueError("Nombre de archivo no válido")

    if any(c not in CARACTERES_PERMITIDOS for c in nombre_archivo):
        raise ValueError("Nombre de archivo no válido")

    salida = nombre_archivo + ".pdf"

    try:
        subprocess.run(["wkhtmltopdf", nombre_archivo, salida], check=False)
    except FileNotFoundError:
        print("Aviso: wkhtmltopdf no está instalado; no se generó el PDF.")

    return salida


def hash_password_legacy(password):
    """Genera el hash de una contraseña para el sistema legado de clientes."""
    sal = os.urandom(16)
    derivado = hashlib.pbkdf2_hmac("sha256", password.encode(), sal, 600_000)
    return sal.hex() + ":" + derivado.hex()


def notificar_cliente(email, mensaje):
    """Envía una notificación al cliente usando el servicio externo."""
    print(f"OK Notification -> {email}: {mensaje}")
    return True
