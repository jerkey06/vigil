"""Verifica la salida de Word y los límites de las plantillas importadas."""

from io import BytesIO

import pytest
from docx import Document
from docx.opc.constants import RELATIONSHIP_TYPE
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from report_samples import DISPLAY_IOCS, DISPLAY_TEXT, NARRATIVE_IOCS, sample_report

from vigil_investigate.reporting.docx import render_docx


@pytest.mark.parametrize(
    ("language", "title", "first", "last", "zone", "cursor"),
    [
        (
            "es",
            "Informe de investigación de incidentes",
            "Información del documento",
            "Conclusión",
            "Zona explícita",
            "Cursor para continuar la línea de tiempo",
        ),
        (
            "en",
            "Incident Investigation Report",
            "Document Information",
            "Conclusion",
            "Explicit zone",
            "Timeline continuation cursor",
        ),
    ],
)
def test_docx_preserves_sections_timeline_and_evidence(language, title, first, last, zone, cursor):
    doc = Document(BytesIO(render_docx(sample_report(language))))
    sections = [
        paragraph.text for paragraph in doc.paragraphs if paragraph.style.name == "Heading 1"
    ]
    text = "\n".join(paragraph.text for paragraph in doc.paragraphs)

    assert len(sections) == len(set(sections)) == 15
    assert sections[0] == first and sections[-1] == last
    assert doc.core_properties.title == title
    assert doc.core_properties.author == "VIGIL"
    assert doc.sections[0].header.paragraphs[0].text == "VIGIL"
    assert doc.core_properties.language == language
    footer = doc.sections[0].footer.paragraphs[0]
    assert footer.text.strip() == ("Página" if language == "es" else "Page")
    assert footer._p.find(qn("w:fldSimple")).get(qn("w:instr")) == "PAGE"
    for value in (
        DISPLAY_TEXT,
        "María García",
        "192[.]0[.]2[.]7",
        "08/Dec/2026",
        zone,
        cursor,
        "line:1",
        "ART-EXAMPLE",
        "EV-EXAMPLE",
        "b" * 64,
    ):
        assert value in text
    assert "DETALLE-EXCLUSIVO-JSON" not in text


def test_imported_template_preserves_style_and_escapes_data(tmp_path):
    path = tmp_path / "institucional.docx"
    document = Document()
    document.sections[0].header.paragraphs[
        0
    ].text = "{{ product.name }} · {{ report.document_information.incident_id }}"
    field = OxmlElement("w:fldSimple")
    field.set(qn("w:instr"), r"PAGE \* MERGEFORMAT")
    document.sections[0].footer.paragraphs[0]._p.append(field)
    document.add_heading("{{ titles.executive_summary }}", level=1)
    paragraph = document.add_paragraph()
    paragraph.add_run("{{ report.executive_summary.what_happened }}").italic = True
    document.add_paragraph("{%p for evidence in report.evidence.results %}")
    document.add_paragraph("{{ loop.index }}. {{ evidence.id }} {{ evidence.sha256 }}")
    document.add_paragraph("{%p endfor %}")
    document.save(path)
    original = path.read_bytes()

    rendered = Document(BytesIO(render_docx(sample_report("en"), path)))
    assert rendered.sections[0].header.paragraphs[0].text == "VIGIL · INC-SYNTHETIC"
    assert rendered.paragraphs[0].text == "Executive Summary"
    assert rendered.paragraphs[0].style.name == "Heading 1"
    assert rendered.paragraphs[1].text == DISPLAY_TEXT
    assert rendered.paragraphs[1].runs[0].italic is True
    assert not rendered.paragraphs[1].hyperlinks
    assert rendered.paragraphs[2].text == f"1. EV-EXAMPLE {'b' * 64}"
    assert path.read_bytes() == original


def test_imported_template_with_a_table_without_grid(tmp_path):
    path = tmp_path / "tabla.docx"
    document = Document()
    table = document.add_table(rows=3, cols=2)
    table.rows[0].cells[0].text = "{%tr for evidence in report.evidence.results %}"
    table.rows[1].cells[0].text = "{{ evidence.id }}"
    table.rows[1].cells[1].text = "{{ evidence.sha256 }}"
    table.rows[2].cells[0].text = "{%tr endfor %}"
    table._tbl.remove(table._tbl.tblGrid)
    document.save(path)

    rendered = Document(BytesIO(render_docx(sample_report("es"), path)))
    texts = [node.text for node in rendered.tables[0]._tbl.iter(qn("w:t"))]
    assert texts == ["EV-EXAMPLE", "b" * 64]


def test_imported_template_keeps_bookmarks_around_tags(tmp_path):
    """Word parte un marcador en varios fragmentos: sin su cierre, las referencias se rompen."""
    path = tmp_path / "marcador.docx"
    document = Document()
    paragraph = document.add_paragraph()
    start, end = OxmlElement("w:bookmarkStart"), OxmlElement("w:bookmarkEnd")
    start.set(qn("w:id"), "7")
    start.set(qn("w:name"), "caso")
    end.set(qn("w:id"), "7")
    paragraph._p.append(start)
    paragraph.add_run("{{ report.document")
    paragraph._p.append(end)
    paragraph.add_run("_information.incident_id }}")
    document.save(path)

    rendered = Document(BytesIO(render_docx(sample_report("es"), path)))
    assert rendered.paragraphs[0].text == "INC-SYNTHETIC"
    body = rendered.element.body
    assert len(list(body.iter(qn("w:bookmarkStart")))) == 1
    assert len(list(body.iter(qn("w:bookmarkEnd")))) == 1


@pytest.mark.parametrize(
    ("expression", "error"),
    [
        ("{{ report.document_information.missing_field }}", "variables inválidos"),
        ("{{ report.language.__class__ }}", "operación Jinja no admitida"),
        ("{% autoescape false %}ejemplo{% endautoescape %}", "operación Jinja no admitida"),
    ],
)
def test_template_rejects_unsupported_expressions(tmp_path, expression, error):
    path = tmp_path / "institucional.docx"
    document = Document()
    document.add_paragraph(expression)
    document.save(path)
    with pytest.raises(ValueError, match=error):
        render_docx(sample_report("es"), path)


def test_template_rejects_external_relationship(tmp_path):
    path = tmp_path / "institucional.docx"
    document = Document()
    document.part.relate_to("https://example.org/", RELATIONSHIP_TYPE.HYPERLINK, is_external=True)
    document.save(path)
    with pytest.raises(ValueError, match="relaciones no admitidas"):
        render_docx(sample_report("es"), path)


def test_template_rejects_nonpagination_field(tmp_path):
    path = tmp_path / "institucional.docx"
    document = Document()
    field = OxmlElement("w:fldSimple")
    field.set(qn("w:instr"), "DATE")
    document.add_paragraph()._p.append(field)
    document.save(path)
    with pytest.raises(ValueError, match="número de página"):
        render_docx(sample_report("es"), path)


def test_invalid_template_package_fails(tmp_path):
    path = tmp_path / "institucional.docx"
    path.write_text("Esto es un archivo de texto.", encoding="utf-8")
    with pytest.raises(ValueError, match="estructura de la plantilla"):
        render_docx(sample_report("es"), path)


def test_docx_escapes_controls_and_defangs_narrative():
    report = sample_report("es")
    report.conclusion.summary = NARRATIVE_IOCS + "\x01"
    original_json = report.to_json()
    document = Document(BytesIO(render_docx(report)))
    assert any(DISPLAY_IOCS + "�" in paragraph.text for paragraph in document.paragraphs)
    assert not any(paragraph.hyperlinks for paragraph in document.paragraphs)
    assert report.to_json() == original_json


def test_imported_template_defangs_text_across_runs_and_in_header(tmp_path):
    path = tmp_path / "institucional.docx"
    document = Document()
    header = document.sections[0].header.paragraphs[0]
    header.text = "Portal https://portal.example/ayuda"
    paragraph = document.add_paragraph()
    paragraph.add_run("ht").italic = True
    paragraph.add_run("tps://").bold = True
    paragraph.add_run("{{ report.incident_details.system }}/caso")
    document.save(path)

    result = Document(BytesIO(render_docx(sample_report("es"), path)))
    assert result.sections[0].header.paragraphs[0].text == "Portal hxxps://portal[.]example/ayuda"
    assert result.paragraphs[0].text == "hxxps://app[.]example/caso"
    runs = result.paragraphs[0].runs
    assert runs[0].italic is True and runs[1].bold is True
    assert not result.paragraphs[0].hyperlinks
