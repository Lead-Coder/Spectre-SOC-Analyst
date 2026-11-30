from io import BytesIO
from xml.sax.saxutils import escape


def build_pdf(result):
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    report = result["report"]
    output = BytesIO()
    styles = getSampleStyleSheet()
    story = [Paragraph("SPECTRE SOC | Incident investigation", styles["Title"])]

    def section(title, lines):
        story.append(Paragraph(title, styles["Heading2"]))
        for value in lines:
            story.append(Paragraph(escape(str(value)), styles["BodyText"]))
            story.append(Spacer(1, 5))

    summary = report["overview"]
    detection = report.get("detection") or {}
    section("Incident overview", [
        report["incident_id"], f'Run {result["run_id"]} | {result.get("completed_at", "")}',
        f'Severity {summary.get("severity")} | Risk {detection.get("risk_score")} | Confidence {detection.get("confidence")}',
    ])
    section("Executive summary", [report["response"]["executive_summary"]])
    section("Detection", [rule["explanation"] for rule in detection.get("rules", [])])
    section("Findings", [f'{item["description"]} | Evidence {", ".join(item["event_ids"])}'
                         for item in report["investigation"]["findings"]])
    section("Observed timeline", [
        f'{row["timestamp"] or "Time unknown"} | {row["description"]} | {row["event_id"]}'
        for row in report["timeline"]
    ])
    section("Inferred stages", [stage["description"] for stage in report["investigation"]["attack_chain"]])
    section("MITRE ATT&CK", [
        f'{item["technique_id"]} {item["technique_name"]} | {item["source_url"]}'
        for item in report.get("mitre_mappings", [])
    ])
    section("Knowledge references", [
        item["metadata"].get("source_url") or item["metadata"].get("title", "Local knowledge")
        for item in report["knowledge"]
    ])
    section("Advisory response", [
        f'{item["priority"]} | {item["title"]} | {item["description"]}'
        for item in report["response"]["recommendations"]
    ])
    section("Missing evidence and limitations", [
        *report["investigation"].get("missing_evidence", []),
        "Evidence reference validation does not establish semantic correctness.",
    ])

    def footer(canvas, document):
        canvas.setFillColor(colors.HexColor("#31516c"))
        canvas.setFont("Helvetica", 9)
        canvas.drawString(72, 35, "SPECTRE SOC")
        canvas.drawRightString(document.pagesize[0] - 72, 35, str(document.page))

    SimpleDocTemplate(output, title="Spectre SOC incident investigation").build(
        story, onFirstPage=footer, onLaterPages=footer,
    )
    return output.getvalue()
