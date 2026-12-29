import streamlit as st
import re
import sqlite3
from datetime import datetime
from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from xml.sax.saxutils import escape

# -------------------------------
# PAGE CONFIGURATION
# -------------------------------

st.set_page_config(
    page_title="IPsec VPN Security Analyzer",
    page_icon="🔐",
    layout="wide"
)

# -------------------------------
# DATABASE
# -------------------------------

conn = sqlite3.connect("assessments.db", check_same_thread=False)

conn.execute("""
CREATE TABLE IF NOT EXISTS assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    date TEXT,
    score INTEGER,
    status TEXT
)
""")
conn.commit()

# -------------------------------
# CUSTOM CSS
# -------------------------------

st.markdown("""
<style>
.stApp {
    background-color: #0b1120;
    color: #ffffff;
}
[data-testid="stSidebar"] {
    background-color: #111c32;
}
h1, h2, h3 {
    color: #66b5ff !important;
}
div[data-testid="stMetric"] {
    background-color: #17243b;
    padding: 20px;
    border-radius: 12px;
    border: 1px solid #263b5b;
}
.stButton button {
    background-color: #1677d2;
    color: white;
    border-radius: 8px;
    border: none;
    padding: 10px 20px;
}
.stButton button:hover {
    background-color: #0758a6;
}
</style>
""", unsafe_allow_html=True)


# -------------------------------
# SECURITY SCORE EXPLANATION
# -------------------------------

def get_score_explanation(score):
    if score >= 80:
        return (
            "Good",
            "Most of the configuration checks passed. "
            "Review all findings and verify the settings in your actual VPN environment."
        )
    elif score >= 50:
        return (
            "Needs Improvement",
            "Some configuration concerns were detected. "
            "Review the findings and recommendations before using the configuration."
        )
    else:
        return (
            "High Risk",
            "Several configuration concerns were detected. "
            "Review and correct the reported issues with a qualified network administrator."
        )


# -------------------------------
# SECURITY ANALYZER
# -------------------------------

def analyze_vpn(config):
    text = config.lower()
    findings = []
    recommendations = []
    score = 100

    # IKE version
    if "ikev1" in text:
        findings.append("IKEv1 configuration detected.")
        recommendations.append(
            "Consider migrating to IKEv2 after compatibility testing."
        )
        score -= 15
    elif "ikev2" not in text:
        findings.append("IKE version is not clearly specified.")
        recommendations.append(
            "Specify and verify the intended IKE version."
        )
        score -= 10

    # Encryption
    if re.search(r"3des|des\b", text):
        findings.append("Legacy DES or 3DES encryption detected.")
        recommendations.append(
            "Replace legacy encryption with a currently approved algorithm."
        )
        score -= 25
    elif "aes-256" not in text and "aes256" not in text:
        findings.append("AES-256 encryption is not confirmed.")
        recommendations.append(
            "Review the encryption strength and supported cipher suites."
        )
        score -= 10

    # Integrity
    if "md5" in text or "sha1" in text:
        findings.append("Legacy integrity algorithm detected.")
        recommendations.append(
            "Review the integrity algorithm and use modern supported options."
        )
        score -= 20
    elif not any(x in text for x in ["sha256", "sha384", "sha512", "gcm"]):
        findings.append("Modern integrity protection is not confirmed.")
        recommendations.append(
            "Verify integrity protection or authenticated encryption settings."
        )
        score -= 10

    # Diffie-Hellman group
    if re.search(r"dh_group\s*=?\s*(1|2|5)\b", text):
        findings.append("A weak Diffie-Hellman group may be configured.")
        recommendations.append(
            "Review DH group selection against current security guidance."
        )
        score -= 20
    elif "dh_group" not in text:
        findings.append("DH group information is missing.")
        recommendations.append(
            "Specify and verify the approved DH group."
        )
        score -= 10

    # Perfect Forward Secrecy
    if "pfs no" in text or "pfs=false" in text or "pfs disabled" in text:
        findings.append("Perfect Forward Secrecy appears disabled.")
        recommendations.append(
            "Review whether PFS should be enabled for your environment."
        )
        score -= 15
    elif "pfs" not in text:
        findings.append("PFS setting is not specified.")
        recommendations.append("Verify the PFS policy.")
        score -= 5

    # VPN lifetime
    lifetime_match = re.search(r"lifetime\s+(\d+)", text)
    if not lifetime_match:
        findings.append("VPN lifetime is not specified.")
        recommendations.append(
            "Specify and verify the VPN lifetime setting."
        )
        score -= 5
    elif int(lifetime_match.group(1)) <= 0:
        findings.append("Invalid VPN lifetime value.")
        recommendations.append(
            "Review the VPN lifetime configuration."
        )
        score -= 10

    # IKE phase validation
    phase1_match = re.search(r"phase1\s+(\S+)", text)
    phase2_match = re.search(r"phase2\s+(\S+)", text)

    if not phase1_match:
        findings.append("IKE Phase 1 setting is not specified.")
        recommendations.append(
            "Specify and verify the IKE Phase 1 configuration."
        )
        score -= 5

    if not phase2_match:
        findings.append("IKE Phase 2 setting is not specified.")
        recommendations.append(
            "Specify and verify the IKE Phase 2 configuration."
        )
        score -= 5

    # Authentication
    if "psk" in text or "pre-shared" in text:
        findings.append("Pre-shared-key authentication is indicated.")
        recommendations.append(
            "Protect and rotate keys securely. Never paste actual secrets here."
        )

    if not any(x in text for x in ["certificate", "psk", "pre-shared", "eap"]):
        findings.append("Authentication method is not specified.")
        recommendations.append(
            "Document and verify the authentication method."
        )
        score -= 10

    score = max(0, min(100, score))

    if score >= 80:
        status = "Good"
    elif score >= 50:
        status = "Needs Improvement"
    else:
        status = "High Risk"

    if not findings:
        findings.append("No issues detected by the basic rule checks.")

    return score, status, findings, recommendations


# -------------------------------
# PDF REPORT HELPERS
# -------------------------------

def create_security_pdf(result):
    buffer = BytesIO()
    pdf = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph(
        "AI-Powered IPsec VPN Protocol Analyzer",
        styles["Heading2"]
    ))
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        "IPsec VPN Security Assessment Report",
        styles["Title"]
    ))
    story.append(Spacer(1, 18))
    story.append(Paragraph(
        f"Date: {escape(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}",
        styles["Normal"]
    ))
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        f"Security Score: {result['score']}/100",
        styles["Heading2"]
    ))
    story.append(Paragraph(
        f"Status: {escape(str(result['status']))}",
        styles["Normal"]
    ))
    story.append(Spacer(1, 15))
    story.append(Paragraph("Security Findings", styles["Heading2"]))

    for finding in result["findings"]:
        story.append(Paragraph(escape(str(finding)), styles["Normal"]))
        story.append(Spacer(1, 6))

    story.append(Spacer(1, 10))
    story.append(Paragraph("Recommendations", styles["Heading2"]))

    if result["recommendations"]:
        for recommendation in result["recommendations"]:
            story.append(Paragraph(
                escape(str(recommendation)), styles["Normal"]
            ))
            story.append(Spacer(1, 6))
    else:
        story.append(Paragraph(
            "No additional recommendations.", styles["Normal"]
        ))

    story.append(Spacer(1, 15))
    story.append(Paragraph(
        "Note: This is a basic rule-based assessment, not a complete security audit.",
        styles["Italic"]
    ))

    pdf.build(story)
    return buffer.getvalue()


def create_compatibility_pdf(results, total, matching, mismatches, missing):
    buffer = BytesIO()
    pdf = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph(
        "IPsec VPN Compatibility Report", styles["Title"]
    ))
    story.append(Spacer(1, 15))
    story.append(Paragraph(
        f"Date: {escape(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}",
        styles["Normal"]
    ))
    story.append(Spacer(1, 10))

    for label, value in [
        ("Total Settings", total),
        ("Matching", matching),
        ("Mismatched", mismatches),
        ("Missing", missing)
    ]:
        story.append(Paragraph(
            f"{label}: {value}", styles["Normal"]
        ))

    story.append(Spacer(1, 15))
    story.append(Paragraph("Detailed Results", styles["Heading2"]))

    for item in results:
        story.append(Paragraph(
            f"Setting: {escape(str(item['Setting']))}", styles["Normal"]
        ))
        story.append(Paragraph(
            f"Endpoint A: {escape(str(item['Endpoint A']))}", styles["Normal"]
        ))
        story.append(Paragraph(
            f"Endpoint B: {escape(str(item['Endpoint B']))}", styles["Normal"]
        ))
        story.append(Paragraph(
            f"Result: {escape(str(item['Result']))}", styles["Normal"]
        ))
        story.append(Spacer(1, 10))

    pdf.build(story)
    return buffer.getvalue()


# -------------------------------
# SIDEBAR
# -------------------------------

st.sidebar.title("🔐 IPsec Analyzer")

page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "VPN Analyzer",
        "Compatibility Checker",
        "Assessment History",
        "About Project"
    ]
)

st.sidebar.markdown("---")
st.sidebar.caption("AI-Powered VPN Security Framework")
st.sidebar.caption("Project Version 1.0")


# -------------------------------
# DASHBOARD
# -------------------------------

if page == "Dashboard":
    st.title("🔐 IPsec VPN Security Dashboard")
    st.write(
        "Welcome to the IPsec VPN Protocol Analyzer "
        "and Security Assessment Framework."
    )
    st.markdown("---")

    data = conn.execute(
        "SELECT COUNT(*), AVG(score) FROM assessments"
    ).fetchone()

    total_assessments = data[0] or 0
    average = round(data[1] or 0)

    col1, col2, col3 = st.columns(3)
    col1.metric("Total Assessments", total_assessments)
    col2.metric("Average Security Score", f"{average}/100")
    col3.metric("Framework Status", "Active")

    st.markdown("---")
    st.subheader("System Features")
    c1, c2 = st.columns(2)

    with c1:
        st.info("🔍 IPsec Configuration Analysis")
        st.info("🛡️ Security Misconfiguration Detection")

    with c2:
        st.info("📊 Security Score Assessment")
        st.info("📄 Assessment History and Reports")

    st.markdown("---")
    st.success("Select VPN Analyzer from the sidebar to begin.")

    st.markdown("---")
    st.subheader("📊 Security Risk Distribution")

    risk_data = conn.execute("""
        SELECT status, COUNT(*)
        FROM assessments
        GROUP BY status
    """).fetchall()

    if risk_data:
        chart_data = {
            "Risk Level": [row[0] for row in risk_data],
            "Number of Assessments": [row[1] for row in risk_data]
        }

        st.bar_chart(
            chart_data,
            x="Risk Level",
            y="Number of Assessments"
        )
    else:
        st.info("No assessment data available yet.")



# -------------------------------
# VPN ANALYZER
# -------------------------------

elif page == "VPN Analyzer":
    st.title("🔍 IPsec VPN Configuration Analyzer")
    st.write(
        "Enter a sample or sanitized VPN configuration "
        "to perform a basic security assessment."
    )

    sample = """IKEv2
encryption aes-256-gcm
integrity sha256
dh_group 14
pfs yes
authentication certificate
lifetime 3600"""

    config = st.text_area(
        "VPN Configuration",
        value=sample,
        height=220,
        placeholder="Enter sanitized VPN configuration..."
    )

    st.warning(
        "Do not enter passwords, private keys, PSKs, "
        "or confidential network information."
    )

    if st.button("Analyze VPN Configuration"):
        if not config.strip():
            st.error("Please enter a configuration.")
        else:
            score, status, findings, recommendations = analyze_vpn(config)

            result = {
                "score": score,
                "status": status,
                "findings": findings,
                "recommendations": recommendations
            }
            st.session_state["last_result"] = result

            conn.execute(
                "INSERT INTO assessments (date, score, status) VALUES (?, ?, ?)",
                (
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    score,
                    status
                )
            )
            conn.commit()

    if "last_result" in st.session_state:
        result = st.session_state["last_result"]

        st.markdown("---")
        st.subheader("Security Assessment Results")

        col1, col2 = st.columns(2)
        col1.metric("Security Score", f"{result['score']}/100")
        col2.metric("Assessment Status", result["status"])
        st.progress(result["score"] / 100)

        # VISUAL SECURITY RISK INDICATOR

        st.subheader("🚦 Security Risk Indicator")

        if result["score"] >= 80:
            st.success("🟢 LOW RISK - Configuration checks look good.")
        elif result["score"] >= 50:
            st.warning("🟡 MEDIUM RISK - Configuration needs improvement.")
        else:
            st.error("🔴 HIGH RISK - Important configuration concerns detected.")

        st.caption(
            "Risk level is based on the implemented configuration rules only."
        )


        st.subheader("📘 Understanding Your Security Score")
        st.write(
            "The score is calculated by starting at 100 and deducting points "
            "when the basic configuration rules detect a concern."
        )

        score_col1, score_col2, score_col3 = st.columns(3)
        score_col1.metric("80–100", "Good")
        score_col2.metric("50–79", "Needs Improvement")
        score_col3.metric("0–49", "High Risk")

        score_name, score_message = get_score_explanation(result["score"])
        st.info(f"**{score_name}:** {score_message}")

        st.caption(
            "Important: This score reflects only the rules implemented in this "
            "prototype. It does not verify a live VPN tunnel, inspect network "
            "packets, or guarantee that a VPN is secure."
        )

        st.subheader("Detected Findings")
        for finding in result["findings"]:
            st.warning(finding)

        st.subheader("Security Recommendations")
        if result["recommendations"]:
            for recommendation in result["recommendations"]:
                st.success(recommendation)
        else:
            st.success("No additional recommendations.")

        report = f"""IPsec VPN Security Assessment Report

Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

Security Score: {result['score']}/100
Status: {result['status']}

Score explanation:
{get_score_explanation(result['score'])[1]}

Findings:
{chr(10).join(result['findings'])}

Recommendations:
{chr(10).join(result['recommendations'])}

Note: This is a basic rule-based assessment, not a complete security audit.
"""

        st.download_button(
            "📄 Download Security Report (TXT)",
            data=report,
            file_name="vpn_security_report.txt",
            mime="text/plain"
        )

        security_pdf = create_security_pdf(result)
        st.download_button(
            "📥 Download PDF Security Report",
            data=security_pdf,
            file_name="vpn_security_report.pdf",
            mime="application/pdf"
        )


# -------------------------------
# VPN COMPATIBILITY CHECKER
# -------------------------------

elif page == "Compatibility Checker":
    st.title("🔄 VPN Configuration Compatibility Checker")
    st.write(
        "Compare two VPN endpoint configurations "
        "and identify differences in their settings."
    )

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("VPN Endpoint A")
        config_a = st.text_area(
            "Enter Endpoint A Configuration",
            value="""IKEv2
encryption aes-256-gcm
integrity sha256
dh_group 14
pfs yes
authentication certificate
phase1 aes256
phase2 aes256
lifetime 3600""",
            height=200,
            key="endpoint_a"
        )

    with col2:
        st.subheader("VPN Endpoint B")
        config_b = st.text_area(
            "Enter Endpoint B Configuration",
            value="""IKEv2
encryption aes-256-gcm
integrity sha256
dh_group 14
pfs yes
authentication certificate
phase1 aes256
phase2 aes256
lifetime 3600""",
            height=200,
            key="endpoint_b"
        )

    st.warning(
        "Do not enter passwords, private keys, PSKs, "
        "or confidential network information."
    )

    if st.button("Compare VPN Configurations"):
        patterns = {
            "IKE Version": r"\bIKEv[12]\b",
            "Encryption": r"encryption\s+([A-Za-z0-9-]+)",
            "Integrity": r"integrity\s+([A-Za-z0-9-]+)",
            "DH Group": r"dh_group\s*=?\s*([A-Za-z0-9-]+)",
            "PFS": r"pfs\s*=?\s*(yes|no|true|false|enabled|disabled)",
            "Authentication": r"authentication\s+([A-Za-z0-9-]+)",
            "IKE Phase 1": r"phase1\s+([A-Za-z0-9-]+)",
            "IKE Phase 2": r"phase2\s+([A-Za-z0-9-]+)",
            "VPN Lifetime": r"lifetime\s+(\d+)"
        }

        def extract_settings(configuration):
            settings = {}
            for name, pattern in patterns.items():
                match = re.search(pattern, configuration, re.IGNORECASE)
                if match:
                    settings[name] = (
                        match.group(1) if match.lastindex else match.group(0)
                    )
                else:
                    settings[name] = "Not specified"
            return settings

        settings_a = extract_settings(config_a)
        settings_b = extract_settings(config_b)
        results = []

        for name in patterns:
            value_a = settings_a[name]
            value_b = settings_b[name]

            if value_a == "Not specified" or value_b == "Not specified":
                status = "Missing setting"
            elif value_a.lower() == value_b.lower():
                status = "Match"
            else:
                status = "Mismatch"

            results.append({
                "Setting": name,
                "Endpoint A": value_a,
                "Endpoint B": value_b,
                "Result": status
            })

        st.session_state["compatibility_results"] = results

    if "compatibility_results" in st.session_state:
        results = st.session_state["compatibility_results"]

        st.markdown("---")
        st.subheader("Compatibility Results")
        st.dataframe(results, width="stretch")

        total = len(results)
        matching = sum(1 for item in results if item["Result"] == "Match")
        mismatches = sum(1 for item in results if item["Result"] == "Mismatch")
        missing = sum(
            1 for item in results if item["Result"] == "Missing setting"
        )

        st.markdown("---")
        st.subheader("📊 Compatibility Summary")
        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Total Settings", total)
        col2.metric("Matching", matching)
        col3.metric("Mismatched", mismatches)
        col4.metric("Missing", missing)

        if mismatches == 0 and missing == 0:
            st.success("All checked settings match!")
        else:
            st.warning(
                f"{mismatches} mismatch(es) and "
                f"{missing} missing setting(s) detected."
            )

        st.info(
            "This is a basic configuration comparison. "
            "It does not test a live VPN connection or prove actual VPN compatibility."
        )

        comparison_report = f"""IPsec VPN COMPATIBILITY REPORT
================================

Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
Total Settings: {total}
Matching Settings: {matching}
Mismatched Settings: {mismatches}
Missing Settings: {missing}

DETAILED RESULTS
================================
"""
        for item in results:
            comparison_report += (
                f"\nSetting: {item['Setting']}"
                f"\nEndpoint A: {item['Endpoint A']}"
                f"\nEndpoint B: {item['Endpoint B']}"
                f"\nResult: {item['Result']}\n"
            )

        st.download_button(
            "📥 Download Compatibility Report (TXT)",
            data=comparison_report,
            file_name="vpn_compatibility_report.txt",
            mime="text/plain"
        )

        compatibility_pdf = create_compatibility_pdf(
            results, total, matching, mismatches, missing
        )
        st.download_button(
            "📥 Download Compatibility PDF Report",
            data=compatibility_pdf,
            file_name="vpn_compatibility_report.pdf",
            mime="application/pdf"
        )

        st.markdown("---")
        st.subheader("📊 Compatibility Risk Visualization")
        chart_data = {
            "Category": ["Matching", "Mismatched", "Missing"],
            "Count": [matching, mismatches, missing]
        }
        st.bar_chart(
            chart_data,
            x="Category",
            y="Count",
            width="stretch"
        )


# -------------------------------
# ASSESSMENT HISTORY
# -------------------------------

elif page == "Assessment History":
    st.title("📊 Assessment History")

    records = conn.execute(
        "SELECT * FROM assessments ORDER BY id DESC"
    ).fetchall()

    if records:
        st.dataframe(
            [
                {
                    "ID": row[0],
                    "Date": row[1],
                    "Score": row[2],
                    "Status": row[3]
                }
                for row in records
            ],
            width="stretch"
        )

        st.markdown("---")
        st.subheader("📈 Security Score History")
        history_data = [
            {
                "Assessment": f"Test {i + 1}",
                "Security Score": row[2]
            }
            for i, row in enumerate(reversed(records))
        ]
        st.line_chart(
            history_data,
            x="Assessment",
            y="Security Score",
            width="stretch"
        )
    else:
        st.info("No assessments available yet.")


# -------------------------------
# ABOUT PROJECT
# -------------------------------

elif page == "About Project":
    st.title("ℹ️ About the Project")

    st.markdown("""
    ### AI-Powered IPsec VPN Protocol Analyzer

    This project aims to assess IPsec VPN configuration security
    and identify potential misconfigurations.

    ### Main Objectives

    - Analyze VPN configuration parameters.
    - Identify potential security weaknesses.
    - Calculate a security assessment score.
    - Provide security recommendations.
    - Compare two VPN endpoint configurations.
    - Maintain assessment history and generate reports.

    ### Technologies

    - Python
    - Streamlit
    - SQLite
    - ReportLab

    ### Current Implementation

    The current version uses rule-based checks. AI/ML integration
    and live VPN traffic analysis are planned enhancements and are
    not part of the current implementation.
    """)

    st.info(
        "This tool provides a basic configuration assessment. "
        "It is not a replacement for a professional security audit."
    )
