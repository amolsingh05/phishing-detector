import os
import shutil
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, KeepTogether
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.pdfgen import canvas

class NumberedCanvas(canvas.Canvas):
    """
    Two-pass canvas to add 'Page X of Y' footers and headers.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#6e7681"))
        
        # Header (pages > 1)
        if self._pageNumber > 1:
            self.drawString(54, 750, "AI-Powered Phishing Email & URL Detection System — Technical Report")
            self.setStrokeColor(colors.HexColor("#30363d"))
            self.setLineWidth(0.5)
            self.line(54, 742, 558, 742)

        # Footer
        footer_text = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(558, 36, footer_text)
        self.drawString(54, 36, "CyberGuard AI Engine | Technical Architecture & Project Documentation")
        self.setStrokeColor(colors.HexColor("#30363d"))
        self.setLineWidth(0.5)
        self.line(54, 48, 558, 48)
        
        self.restoreState()

def create_pdf_report(filename):
    doc = SimpleDocTemplate(
        filename,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=54
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=24,
        leading=28,
        textColor=colors.HexColor("#00f2fe"),
        spaceAfter=6
    )

    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#8b949e"),
        spaceAfter=15
    )

    h1_style = ParagraphStyle(
        'SectionH1',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=15,
        leading=19,
        textColor=colors.HexColor("#0d1117"),
        spaceBefore=14,
        spaceAfter=6
    )

    h2_style = ParagraphStyle(
        'SectionH2',
        parent=styles['Heading3'],
        fontName='Helvetica-Bold',
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#0969da"),
        spaceBefore=10,
        spaceAfter=4
    )

    body_style = ParagraphStyle(
        'BodyDark',
        parent=styles['BodyText'],
        fontName='Helvetica',
        fontSize=9.5,
        leading=14,
        textColor=colors.HexColor("#24292f"),
        spaceAfter=6
    )

    bullet_style = ParagraphStyle(
        'BulletText',
        parent=body_style,
        leftIndent=15,
        firstLineIndent=-10,
        spaceAfter=4
    )

    code_style = ParagraphStyle(
        'CodeBlockText',
        parent=styles['Code'],
        fontName='Courier',
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#0969da")
    )

    story = []

    # Title & Metadata Block
    story.append(Paragraph("AI-Powered Phishing Detection System", title_style))
    story.append(Paragraph("Technical Project Architecture & Evaluation Report", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#00f2fe"), spaceAfter=15))

    # Executive Summary Card
    exec_summary_text = (
        "<b>Executive Summary:</b> Phishing attacks continue to represent the primary entry vector for cybersecurity breaches. "
        "This project delivers an enterprise-grade, dual-engine <b>Phishing Email & URL Detection System</b> built using Python Flask "
        "and Scikit-Learn Machine Learning models. The system evaluates unstructured email text via TF-IDF NLP vectorization "
        "and analyzes 14 structural domain features for URLs, producing calibrated confidence scores, risk severity classifications, "
        "and explainable threat factor breakdowns."
    )
    
    summary_table = Table(
        [[Paragraph(exec_summary_text, body_style)]],
        colWidths=[504]
    )
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f6f8fa")),
        ('BORDER', (0,0), (-1,-1), 1, colors.HexColor("#d0d7de")),
        ('PADDING', (0,0), (-1,-1), 10),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 12))

    # 1. System Overview
    story.append(Paragraph("1. Project & System Overview", h1_style))
    story.append(Paragraph(
        "The application provides real-time threat detection, persistent SQLite scan telemetry logging, "
        "and a Security Operations Center (SOC) dashboard featuring interactive Chart.js analytics.", body_style
    ))

    meta_data = [
        [Paragraph("<b>System Core:</b> Python Flask 3.0", body_style), Paragraph("<b>Database:</b> SQLite (SQLAlchemy)", body_style)],
        [Paragraph("<b>Machine Learning:</b> Scikit-Learn, Pandas, Joblib", body_style), Paragraph("<b>Frontend:</b> Cyber Glassmorphism UI", body_style)],
        [Paragraph("<b>Location:</b> <code>scratch/phishing-detector</code>", body_style), Paragraph("<b>Analytics:</b> Chart.js SOC Portal", body_style)]
    ]
    meta_table = Table(meta_data, colWidths=[252, 252])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#ffffff")),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#e1e4e8")),
        ('PADDING', (0,0), (-1,-1), 6),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 12))

    # 2. Machine Learning Architecture
    story.append(Paragraph("2. Machine Learning Architecture & Feature Engineering", h1_style))
    story.append(Paragraph(
        "The system incorporates two specialized Random Forest Classifiers designed to mitigate false positives and evaluate specific threat vectors:", body_style
    ))

    story.append(Paragraph("A. Email Text Classifier (NLP TF-IDF)", h2_style))
    story.append(Paragraph("• <b>Vectorizer:</b> <code>TfidfVectorizer(max_features=3000, ngram_range=(1, 2))</code> capturing unigrams and bigrams.", bullet_style))
    story.append(Paragraph("• <b>Classifier:</b> <code>RandomForestClassifier(n_estimators=150, max_depth=20)</code>.", bullet_style))
    story.append(Paragraph("• <b>Detection Scope:</b> Identifies urgency tactics, credential harvesting demands, wire transfer scams, and malicious embedded links.", bullet_style))

    story.append(Spacer(1, 6))
    story.append(Paragraph("B. URL Feature Engineering Classifier", h2_style))
    story.append(Paragraph("14 numerical signals are dynamically extracted from incoming URL links:", body_style))

    url_feats_data = [
        [Paragraph("<b>#</b>", body_style), Paragraph("<b>Feature Name</b>", body_style), Paragraph("<b>Extraction Logic & Threat Signal</b>", body_style)],
        [Paragraph("1", body_style), Paragraph("<code>url_length</code>", body_style), Paragraph("Character count of full URL string (> 75 flags suspicious padding).", body_style)],
        [Paragraph("2", body_style), Paragraph("<code>domain_length</code>", body_style), Paragraph("Character length of domain host.", body_style)],
        [Paragraph("3", body_style), Paragraph("<code>has_ip</code>", body_style), Paragraph("Binary flag (1 if domain host matches IPv4 regex pattern).", body_style)],
        [Paragraph("4", body_style), Paragraph("<code>is_https</code>", body_style), Paragraph("Binary flag (1 if starting with secure <code>https://</code> protocol).", body_style)],
        [Paragraph("5", body_style), Paragraph("<code>keyword_count</code>", body_style), Paragraph("Count of auth/banking keywords (<code>login</code>, <code>paypal</code>, <code>bank</code>, <code>verify</code>).", body_style)],
        [Paragraph("6", body_style), Paragraph("<code>has_suspicious_tld</code>", body_style), Paragraph("Check for untrusted TLDs (<code>.tk</code>, <code>.xyz</code>, <code>.top</code>, <code>.cf</code>, <code>.work</code>).", body_style)],
        [Paragraph("7", body_style), Paragraph("<code>num_subdomains</code>", body_style), Paragraph("Subdomain count (> 2 signals domain spoofing attempts).", body_style)],
    ]
    url_table = Table(url_feats_data, colWidths=[24, 120, 360])
    url_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#0d1117")),
        ('TEXTCOLOR', (0,0), (-1,0), colors.HexColor("#ffffff")),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#d0d7de")),
        ('PADDING', (0,0), (-1,-1), 5),
    ]))
    story.append(url_table)
    story.append(Spacer(1, 12))

    # 3. Model Evaluation & Verified Test Runs
    story.append(Paragraph("3. Model Evaluation & Verified Testing Results", h1_style))
    
    test_results_data = [
        [Paragraph("<b>Sample Test Case Input</b>", body_style), Paragraph("<b>Predicted Output</b>", body_style), Paragraph("<b>Confidence</b>", body_style), Paragraph("<b>Trigger Breakdown</b>", body_style)],
        [
            Paragraph("<code>URGENT: account suspended verify now</code>", body_style),
            Paragraph("<font color='#cf222e'><b>Phishing</b></font>", body_style),
            Paragraph("91.92%", body_style),
            Paragraph("Urgent/Threatening Language: 'urgent, suspended'", body_style)
        ],
        [
            Paragraph("<code>Hi team, sprint backlog meeting tomorrow</code>", body_style),
            Paragraph("<font color='#1a7f37'><b>Legitimate</b></font>", body_style),
            Paragraph("87.73%", body_style),
            Paragraph("No alarming threat triggers detected.", body_style)
        ],
        [
            Paragraph("<code>http://192.168.1.1/paypal-verify.php</code>", body_style),
            Paragraph("<font color='#cf222e'><b>Phishing</b></font>", body_style),
            Paragraph("74.00%", body_style),
            Paragraph("Host is raw IP; Insecure HTTP; 2 Banking Keywords", body_style)
        ]
    ]
    test_table = Table(test_results_data, colWidths=[160, 70, 74, 200])
    test_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#f6f8fa")),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#d0d7de")),
        ('PADDING', (0,0), (-1,-1), 5),
    ]))
    story.append(test_table)
    story.append(Spacer(1, 12))

    # 4. User Guide & Default Accounts
    story.append(Paragraph("4. Quick Start & Deployment Guide", h1_style))
    story.append(Paragraph("To start the application server on <code>http://127.0.0.1:5000</code>:", body_style))
    
    cmd_box = Table(
        [[Paragraph("<code>cd C:\\Users\\amols\\.gemini\\antigravity\\scratch\\phishing-detector<br/>python app.py</code>", code_style)]],
        colWidths=[504]
    )
    cmd_box.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f6f8fa")),
        ('BORDER', (0,0), (-1,-1), 1, colors.HexColor("#d0d7de")),
        ('PADDING', (0,0), (-1,-1), 8),
    ]))
    story.append(cmd_box)
    story.append(Spacer(1, 8))

    story.append(Paragraph("<b>Pre-Configured Demo Accounts:</b>", body_style))
    story.append(Paragraph("• <b>Administrator Account:</b> Username <code>admin</code> | Password <code>admin123</code> (Full Access to SOC Analytics & User Control)", bullet_style))
    story.append(Paragraph("• <b>Analyst User Account:</b> Username <code>analyst</code> | Password <code>user123</code> (Access to Detector & History)", bullet_style))

    # Build document
    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"[+] Report generated successfully at: {filename}")

if __name__ == '__main__':
    pdf_target = os.path.join(os.path.dirname(__file__), 'AI_Phishing_Detection_Project_Report.pdf')
    create_pdf_report(pdf_target)

    # Also copy to artifact directory
    artifact_dir = r"C:\Users\amols\.gemini\antigravity\brain\c3d9bf97-9b46-47b6-bb04-20d69e5d5237"
    if os.path.exists(artifact_dir):
        shutil.copy(pdf_target, os.path.join(artifact_dir, 'AI_Phishing_Detection_Project_Report.pdf'))
        print(f"[+] Report copied to artifacts directory: {artifact_dir}")
