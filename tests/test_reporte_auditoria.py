from unittest.mock import patch

import pytest

from app import reporte_auditoria


def test_convierte_un_html_valido():
    with patch.object(reporte_auditoria.subprocess, "run") as ejecutar:
        salida = reporte_auditoria.convertir_a_pdf("informe.html")

    assert salida == "informe.html.pdf"
    ejecutar.assert_called_once_with(
        ["wkhtmltopdf", "informe.html", "informe.html.pdf"],
        check=False,
    )


def test_rechaza_nombre_con_espacios():
    with patch.object(reporte_auditoria.subprocess, "run") as ejecutar:
        with pytest.raises(ValueError):
            reporte_auditoria.convertir_a_pdf("informe final.html")

    ejecutar.assert_not_called()


def test_misma_password_genera_sales_distintas():
    primero = reporte_auditoria.hash_password_legacy("clave-de-prueba")
    segundo = reporte_auditoria.hash_password_legacy("clave-de-prueba")

    sal_1, hash_1 = primero.split(":")
    sal_2, hash_2 = segundo.split(":")

    assert len(bytes.fromhex(sal_1)) == 16
    assert len(bytes.fromhex(hash_1)) == 32
    assert sal_1 != sal_2
    assert hash_1 != hash_2

def test_avisa_si_falta_wkhtmltopdf(capsys):
    with patch.object(
        reporte_auditoria.subprocess,
        "run",
        side_effect=FileNotFoundError,
    ):
        salida = reporte_auditoria.convertir_a_pdf("informe.html")

    assert salida == "informe.html.pdf"
    assert "no se generó el PDF" in capsys.readouterr().out