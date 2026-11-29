""" reporter.py
Generates a PDF forensic investigation report.

The module transforms file comparison results, metadata anomalies and
severity assessments into a structured PDF document.

The report includes:
    - Investigation summary and snapshot information.
    - Distribution of detected file changes.
    - Severity classification chart.
    - Detailed analysis of modified files.
    - Metadata anomaly descriptions.
    - Methodological notes and limitations.

Matplotlib is used to generate charts, while ReportLab handles
the layout and generation of the final PDF document.
"""

import os
from collections import Counter
from datetime import datetime
from io import BytesIO

import matplotlib
matplotlib.use("Agg")

import matplotlib.pyplot as plt

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    Image,
    PageBreak
)


def create_chart(values, title):
    """Generate a bar chart representing a distribution of values.

    Args:
        values: Dictionary containing category names and their counts.
        title: Title displayed above the generated chart.

    Returns:
        A BytesIO object containing the chart as a PNG image.

    If no values are available, a message indicating that no changes
    were detected is displayed instead of an empty chart.
    """

    # Store the generated image in memory instead of creating a file.
    buffer = BytesIO()

    labels = list(values.keys())
    counts = list(values.values())

    plt.figure(figsize=(6, 3.5))

    # Generate a bar chart when there are values to display.
    if counts and sum(counts) > 0:
        plt.bar(labels, counts, color="#2878B5")
        plt.ylabel("Number of files")
        plt.title(title)
        plt.xticks(rotation=25, ha="right")

    # Display a message when no changes have been detected.
    else:
        plt.text(
            0.5, 0.5,
            "No detected changes",
            ha="center",
            va="center"
        )
        plt.title(title)

    # Adjust the layout and save the chart as a PNG image.
    plt.tight_layout()
    plt.savefig(buffer, format="png", dpi=150)
    plt.close()

    # Reset the buffer position so ReportLab can read the image.
    buffer.seek(0)

    return buffer


def generate_report(changes, anomalies, rules, output,
                    from_label, to_label, root):
    """Generate a PDF forensic report from investigation results.

    Args:
        changes: List of changes identified by the snapshot comparer.
        anomalies: List of suspicious metadata changes.
        rules: Severity configuration loaded from the YAML rules file.
        output: Destination path of the generated PDF report.
        from_label: Name of the older snapshot.
        to_label: Name of the newer snapshot.
        root: Directory monitored during the investigation.

    Returns:
        Absolute path to the generated PDF report.

    Each detected change receives a severity assessment using the
    configured rules. The results are summarized through tables,
    charts and descriptions of suspicious files.
    """

    # Load the default ReportLab styles.
    styles = getSampleStyleSheet()

    # Configure the PDF document using A4 paper and custom margins.
    doc = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=1.5 * cm,
        leftMargin=1.5 * cm,
        topMargin=1.5 * cm,
        bottomMargin=1.5 * cm
    )

    # ReportLab elements are added to this list in document order.
    elements = []

    # ---------------------------------------------------------
    # 1. SEVERITY ASSESSMENT
    # ---------------------------------------------------------

    # Import the severity calculation function.
    from fic.severity import calculate_severity

    results = []

    # Calculate the severity of every detected file change.
    for change in changes:
        severity = calculate_severity(change, anomalies, rules)

        results.append({
            "change": change,
            "severity": severity
        })

    # Count the occurrences of each change type and severity category.
    change_counts = Counter(
        item["change"]["type"] for item in results
    )

    severity_counts = Counter(
        item["severity"]["category"] for item in results
    )

    # ---------------------------------------------------------
    # 2. REPORT COVER AND INVESTIGATION INFORMATION
    # ---------------------------------------------------------

    elements.append(Paragraph(
        "FILE INTEGRITY FORENSIC REPORT",
        styles["Title"]
    ))

    elements.append(Spacer(1, 15))

    # Display basic information about the investigation.
    elements.append(Paragraph(
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        styles["Normal"]
    ))

    elements.append(Paragraph(
        f"Monitored directory: {root}",
        styles["Normal"]
    ))

    elements.append(Paragraph(
        f"Baseline snapshot: {from_label}",
        styles["Normal"]
    ))

    elements.append(Paragraph(
        f"Comparison snapshot: {to_label}",
        styles["Normal"]
    ))

    elements.append(Spacer(1, 20))

    # ---------------------------------------------------------
    # 3. INVESTIGATION SUMMARY
    # ---------------------------------------------------------

    elements.append(Paragraph(
        "1. Investigation Summary",
        styles["Heading1"]
    ))

    # Summarize the investigation results.
    summary = [
        ["Metric", "Result"],
        ["Total detected changes", str(len(changes))],
        ["Detected anomalies", str(len(anomalies))],
        ["Critical changes", str(severity_counts["CRITICAL"])],
        ["High severity changes", str(severity_counts["HIGH"])],
        ["Medium severity changes", str(severity_counts["MEDIUM"])],
        ["Low severity changes", str(severity_counts["LOW"])]
    ]

    table = Table(summary, colWidths=[9 * cm, 6 * cm])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#24476B")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))

    elements.append(table)
    elements.append(Spacer(1, 20))

    # ---------------------------------------------------------
    # 4. FILE CHANGE DISTRIBUTION
    # ---------------------------------------------------------

    elements.append(Paragraph(
        "2. File Change Distribution",
        styles["Heading1"]
    ))

    # Generate a chart showing the frequency of each change type.
    chart = create_chart(change_counts, "Detected File Changes")

    elements.append(Image(
        chart,
        width=15 * cm,
        height=8 * cm
    ))

    # ---------------------------------------------------------
    # 5. SEVERITY DISTRIBUTION
    # ---------------------------------------------------------

    elements.append(Paragraph(
        "3. Severity Distribution",
        styles["Heading1"]
    ))

    # Generate a chart showing the distribution of severity categories.
    chart = create_chart(severity_counts, "Severity Classification")

    elements.append(Image(
        chart,
        width=15 * cm,
        height=8 * cm
    ))

    elements.append(PageBreak())

    # ---------------------------------------------------------
    # 6. DETAILED FILE ANALYSIS
    # ---------------------------------------------------------

    elements.append(Paragraph(
        "4. Detailed File Analysis",
        styles["Heading1"]
    ))

    # Prepare a table containing the results for each affected file.
    data = [[
        "File",
        "Change",
        "Severity",
        "Score",
        "TLSH"
    ]]

    for item in results:
        change = item["change"]

        # Display N/A when TLSH similarity could not be calculated.
        distance = change.get("distance")
        distance_text = str(distance) if distance is not None else "N/A"

        data.append([
            change["path"],
            change["type"],
            item["severity"]["category"],
            str(item["severity"]["score"]),
            distance_text
        ])

    # Handle investigations where no changes were detected.
    if len(data) == 1:
        data.append(["No changes", "-", "-", "-", "-"])

    table = Table(
        data,
        colWidths=[6 * cm, 3 * cm, 2.5 * cm, 1.5 * cm, 2 * cm],
        repeatRows=1
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#24476B")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE")
    ]))

    elements.append(table)

    # ---------------------------------------------------------
    # 7. METADATA ANOMALIES
    # ---------------------------------------------------------

    elements.append(Spacer(1, 20))

    elements.append(Paragraph(
        "5. Metadata Anomalies",
        styles["Heading1"]
    ))

    # List suspicious metadata changes and their associated files.
    if anomalies:
        for anomaly in anomalies:
            elements.append(Paragraph(
                f"<b>{anomaly['type']}</b>: {anomaly['path']}",
                styles["Normal"]
            ))

            elements.append(Spacer(1, 5))

    else:
        elements.append(Paragraph(
            "No metadata anomalies detected.",
            styles["Normal"]
        ))

    # ---------------------------------------------------------
    # 8. METHODOLOGICAL NOTES AND LIMITATIONS
    # ---------------------------------------------------------

    elements.append(Spacer(1, 20))

    elements.append(Paragraph(
        "6. Interpretation and Limitations",
        styles["Heading1"]
    ))

    elements.append(Paragraph(
        "Severity scores are generated using configurable path-based "
        "rules and change modifiers. TLSH distances indicate approximate "
        "content similarity and are not proof of malicious activity. "
        "Metadata anomalies are indicators requiring further investigation. "
        "A lack of detected anomalies does not establish that a file is safe.",
        styles["Normal"]
    ))

    # ---------------------------------------------------------
    # 9. PDF GENERATION
    # ---------------------------------------------------------

    # Build the final PDF using the collected document elements.
    doc.build(elements)

    return os.path.abspath(output)
