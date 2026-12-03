
# ============================================================
# HEALTHSHIELD
# Cybersecurity Monitoring for Health Education and Promotion
# Developed using Python, Streamlit, Pandas, NumPy and Plotly
# ============================================================

import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px

from datetime import datetime, timedelta
from collections import Counter
import hashlib

# ============================================================
# 1. APPLICATION CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="HealthShield | Public Health Cybersecurity",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
.main {
    background-color: #f5f8fc;
}
[data-testid="stMetric"] {
    background-color: white;
    border: 1px solid #e2e8f0;
    padding: 15px;
    border-radius: 10px;
}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ HealthShield")
st.subheader(
    "Cybersecurity Monitoring for Health Education "
    "and Health Promotion Programmes"
)

st.caption(
    "Protecting participant information, programme data "
    "and public health confidence."
)

# ============================================================
# 2. USER ROLES AND ACCESS PERMISSIONS
# ============================================================

USERS = {
    "EDU001": "Health Educator",
    "PRO002": "Programme Officer",
    "ANA003": "Data Analyst",
    "ADM004": "Administrator"
}

PERMISSIONS = {
    "Health Educator": [
        "education_materials",
        "campaign_roster"
    ],

    "Programme Officer": [
        "campaign_roster",
        "programme_reports"
    ],

    "Data Analyst": [
        "aggregate_reports"
    ],

    "Administrator": [
        "education_materials",
        "campaign_roster",
        "programme_reports",
        "aggregate_reports",
        "restricted_followup"
    ]
}

PROGRAMMES = [
    "Maternal Health Education",
    "HIV Awareness",
    "Malaria Prevention",
    "Vaccination Awareness",
    "Nutrition Education"
]

# ============================================================
# 3. SYNTHETIC DATA GENERATION
# ============================================================

@st.cache_data
def generate_data():

    rng = np.random.default_rng(42)

    records = []

    now = datetime.now()

    # Generate normal staff activity

    for i in range(200):

        user = rng.choice(list(USERS.keys()))

        role = USERS[user]

        resource = rng.choice(PERMISSIONS[role])

        timestamp = now - timedelta(
            minutes=int(rng.integers(0, 10080))
        )

        records.append({
            "timestamp": timestamp,
            "user_id": user,
            "role": role,
            "action": "READ",
            "resource": resource,
            "programme": rng.choice(PROGRAMMES),
            "records_accessed": int(
                rng.integers(1, 8)
            ),
            "success": True,
            "source_ip": f"192.168.1.{rng.integers(2, 250)}"
        })

    # Simulated unauthorized access

    records.append({
        "timestamp": now - timedelta(minutes=15),
        "user_id": "EDU001",
        "role": "Health Educator",
        "action": "READ",
        "resource": "restricted_followup",
        "programme": "HIV Awareness",
        "records_accessed": 3,
        "success": True,
        "source_ip": "203.0.113.10"
    })

    # Simulated bulk data export

    records.append({
        "timestamp": now - timedelta(minutes=10),
        "user_id": "ANA003",
        "role": "Data Analyst",
        "action": "EXPORT",
        "resource": "aggregate_reports",
        "programme": "Vaccination Awareness",
        "records_accessed": 85,
        "success": True,
        "source_ip": "203.0.113.20"
    })

    # Simulated repeated login failures

    for i in range(6):

        records.append({
            "timestamp": now - timedelta(
                minutes=5-i
            ),
            "user_id": "EDU001",
            "role": "Health Educator",
            "action": "LOGIN",
            "resource": "login_portal",
            "programme": "Maternal Health Education",
            "records_accessed": 0,
            "success": False,
            "source_ip": "203.0.113.30"
        })

    # Simulated unusual after-hours activity

    records.append({
        "timestamp": now.replace(
            hour=23,
            minute=15,
            second=0,
            microsecond=0
        ) - timedelta(days=1),
        "user_id": "PRO002",
        "role": "Programme Officer",
        "action": "EXPORT",
        "resource": "campaign_roster",
        "programme": "Malaria Prevention",
        "records_accessed": 12,
        "success": True,
        "source_ip": "203.0.113.40"
    })

    return pd.DataFrame(records)


# ============================================================
# 4. CYBERSECURITY THREAT DETECTION ENGINE
# ============================================================

def detect_threats(df):

    alerts = []

    df = df.sort_values("timestamp").copy()

    failed_logins = df[
        (df["action"] == "LOGIN") &
        (~df["success"])
    ]

    for _, row in df.iterrows():

        score = 0
        reasons = []

        # RULE 1: Unauthorized resource access

        allowed = PERMISSIONS.get(row["role"], [])

        if (
            row["resource"] not in allowed
            and row["action"] != "LOGIN"
        ):

            score += 50

            reasons.append(
                "Unauthorized resource access"
            )

        # RULE 2: Excessive record access

        if row["records_accessed"] > 30:

            score += 35

            reasons.append(
                "Excessive record access"
            )

        # RULE 3: Repeated failed login attempts

        recent_failures = failed_logins[
            (failed_logins["user_id"] == row["user_id"]) &
            (
                failed_logins["timestamp"] >=
                row["timestamp"] - timedelta(minutes=10)
            ) &
            (
                failed_logins["timestamp"] <=
                row["timestamp"]
            )
        ]

        if len(recent_failures) >= 5:

            score += 35

            reasons.append(
                "Repeated failed login attempts"
            )

        # RULE 4: After-hours activity

        if (
            row["timestamp"].hour < 6
            or row["timestamp"].hour >= 20
        ):

            score += 15

            reasons.append(
                "Unusual after-hours activity"
            )

        # CLASSIFY RISK

        if score >= 60:
            risk = "HIGH"

        elif score >= 35:
            risk = "MEDIUM"

        elif score > 0:
            risk = "LOW"

        else:
            continue

        alerts.append({
            "timestamp": row["timestamp"],
            "user_id": row["user_id"],
            "role": row["role"],
            "programme": row["programme"],
            "resource": row["resource"],
            "risk_score": score,
            "risk_level": risk,
            "reason": "; ".join(reasons)
        })

    return pd.DataFrame(alerts)


# ============================================================
# 5. DATA INTEGRITY DEMONSTRATION
# ============================================================

def calculate_hash(data):

    return hashlib.sha256(
        data.encode("utf-8")
    ).hexdigest()


# ============================================================
# 6. LOAD DATA
# ============================================================

df = generate_data()

alerts = detect_threats(df)

# ============================================================
# 7. SIDEBAR NAVIGATION
# ============================================================

st.sidebar.title("🛡️ HealthShield")

page = st.sidebar.radio(
    "Navigation Menu",
    [
        "Dashboard",
        "Security Alerts",
        "Access Logs",
        "Public Health Impact",
        "Access Permission Checker",
        "Data Integrity",
        "Cybersecurity Education",
        "About the Project"
    ]
)

st.sidebar.divider()

st.sidebar.info(
    "HealthShield is an educational prototype "
    "using synthetic data."
)

# ============================================================
# 8. DASHBOARD
# ============================================================

if page == "Dashboard":

    st.header("📊 Security Monitoring Dashboard")

    total_participants = 500

    total_access = len(df)

    total_alerts = len(alerts)

    high_alerts = (
        len(alerts[alerts["risk_level"] == "HIGH"])
        if not alerts.empty else 0
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Programme Participants",
        total_participants
    )

    col2.metric(
        "Access Activities",
        total_access
    )

    col3.metric(
        "Suspicious Activities",
        total_alerts
    )

    col4.metric(
        "High Risk Alerts",
        high_alerts
    )

    st.divider()

    left, right = st.columns(2)

    with left:

        st.subheader("Programme Access Distribution")

        programme_data = (
            df.groupby("programme")
            .size()
            .reset_index(name="Access Count")
        )

        fig = px.bar(
            programme_data,
            x="programme",
            y="Access Count",
            color="programme",
            title="Access by Health Programme"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    with right:

        st.subheader("Cybersecurity Risk Distribution")

        if not alerts.empty:

            risk_data = (
                alerts["risk_level"]
                .value_counts()
                .reset_index()
            )

            risk_data.columns = [
                "Risk Level",
                "Count"
            ]

            fig = px.pie(
                risk_data,
                names="Risk Level",
                values="Count",
                hole=0.45
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        else:

            st.success(
                "No suspicious activities detected."
            )

    st.subheader("Latest Security Incidents")

    if not alerts.empty:

        st.dataframe(
            alerts.sort_values(
                "timestamp",
                ascending=False
            ),
            use_container_width=True,
            hide_index=True
        )

# ============================================================
# 9. SECURITY ALERTS
# ============================================================

elif page == "Security Alerts":

    st.header("🚨 Cybersecurity Threat Alerts")

    if alerts.empty:

        st.success("No alerts detected.")

    else:

        risk_filter = st.selectbox(
            "Select Risk Level",
            ["ALL", "HIGH", "MEDIUM", "LOW"]
        )

        filtered = alerts.copy()

        if risk_filter != "ALL":

            filtered = filtered[
                filtered["risk_level"] == risk_filter
            ]

        st.metric(
            "Total Alerts",
            len(filtered)
        )

        st.dataframe(
            filtered.sort_values(
                "timestamp",
                ascending=False
            ),
            use_container_width=True,
            hide_index=True
        )

        st.subheader("Recommended Security Responses")

        st.markdown("""
        **HIGH RISK**
        - Investigate immediately.
        - Review the user's permissions.
        - Preserve relevant security logs.
        - Escalate confirmed incidents.

        **MEDIUM RISK**
        - Verify the activity.
        - Review access patterns.
        - Confirm whether the activity was authorized.

        **LOW RISK**
        - Monitor the activity.
        - Document the event.
        """)

# ============================================================
# 10. ACCESS LOGS
# ============================================================

elif page == "Access Logs":

    st.header("📁 Health Programme Access Logs")

    st.write(
        "Monitor simulated user activities "
        "across health promotion programmes."
    )

    search_user = st.selectbox(
        "Filter by User",
        ["ALL"] + list(USERS.keys())
    )

    filtered_logs = df.copy()

    if search_user != "ALL":

        filtered_logs = filtered_logs[
            filtered_logs["user_id"] == search_user
        ]

    st.dataframe(
        filtered_logs.sort_values(
            "timestamp",
            ascending=False
        ),
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "⬇️ Download Access Logs",
        data=df.to_csv(index=False),
        file_name="healthshield_access_logs.csv",
        mime="text/csv"
    )

# ============================================================
# 11. PUBLIC HEALTH IMPACT
# ============================================================

elif page == "Public Health Impact":

    st.header("❤️ Public Health Impact Assessment")

    st.write(
        "This section demonstrates how cybersecurity "
        "incidents could affect health education "
        "and health promotion programmes."
    )

    impacts = {

        "Maternal Health Education":
        "Unauthorized disclosure of participant "
        "information could reduce confidence in "
        "maternal health education and follow-up.",

        "HIV Awareness":
        "Exposure of sensitive programme information "
        "could discourage participation and undermine "
        "trust.",

        "Malaria Prevention":
        "Manipulated campaign information could affect "
        "programme monitoring and evaluation.",

        "Vaccination Awareness":
        "Disruption of programme records could affect "
        "participant follow-up and campaign planning.",

        "Nutrition Education":
        "Loss of programme information could interrupt "
        "continuity and evaluation of education activities."
    }

    for programme, impact in impacts.items():

        with st.expander(programme):

            st.write(impact)

    st.divider()

    st.subheader("Potentially Affected Programmes")

    if not alerts.empty:

        programme_alerts = (
            alerts.groupby("programme")
            .size()
            .reset_index(name="Number of Alerts")
        )

        fig = px.bar(
            programme_alerts,
            x="programme",
            y="Number of Alerts",
            color="Number of Alerts"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    st.warning(
        "Detected alerts indicate potential security "
        "concerns, not confirmed public health harm."
    )

# ============================================================
# 12. ACCESS PERMISSION CHECKER
# ============================================================

elif page == "Access Permission Checker":

    st.header("🔐 User Access Permission Checker")

    st.write(
        "Demonstrate role-based access permissions "
        "for a digital health promotion programme."
    )

    selected_user = st.selectbox(
        "Select Staff User",
        list(USERS.keys())
    )

    selected_resource = st.selectbox(
        "Select Information Resource",
        [
            "education_materials",
            "campaign_roster",
            "programme_reports",
            "aggregate_reports",
            "restricted_followup"
        ]
    )

    role = USERS[selected_user]

    st.write("Staff Role:", role)

    if selected_resource in PERMISSIONS[role]:

        st.success(
            "ACCESS ALLOWED: This role has permission "
            "to access the selected resource."
        )

    else:

        st.error(
            "ACCESS DENIED: This role does not have "
            "permission to access the selected resource."
        )

    st.caption(
        "This is a simulated permission checker, "
        "not a real authentication or access-control system."
    )

# ============================================================
# 13. DATA INTEGRITY
# ============================================================

elif page == "Data Integrity":

    st.header("🔏 Data Integrity Demonstration")

    st.write(
        "SHA-256 hashing demonstrates how digital "
        "fingerprints can help identify changes "
        "to health programme records."
    )

    original = st.text_input(
        "Enter a sample health programme record",
        value="Vaccination awareness programme attendance: 120"
    )

    modified = st.text_input(
        "Enter a modified version",
        value="Vaccination awareness programme attendance: 120"
    )

    if st.button("Check Data Integrity"):

        original_hash = calculate_hash(original)

        modified_hash = calculate_hash(modified)

        col1, col2 = st.columns(2)

        with col1:

            st.write("Original SHA-256")

            st.code(original_hash)

        with col2:

            st.write("Modified SHA-256")

            st.code(modified_hash)

        if original_hash == modified_hash:

            st.success(
                "The two records match."
            )

        else:

            st.error(
                "The records differ. A change has been detected."
            )

    st.caption(
        "This is a hash comparison demonstration. "
        "A real integrity monitoring system would also "
        "need trusted stored hashes, access controls, "
        "and protected audit records."
    )

# ============================================================
# 14. CYBERSECURITY AWARENESS EDUCATION
# ============================================================

elif page == "Cybersecurity Education":

    st.header("🎓 Cybersecurity Awareness for Health Workers")

    st.write(
        "An educational component connecting cybersecurity "
        "to health education and health promotion."
    )

    lessons = {

        "Phishing Awareness":
        """
        Phishing occurs when attackers send deceptive "
        "messages to trick health workers into revealing "
        "passwords or confidential information.

        Prevention:
        - Verify suspicious emails.
        - Avoid unknown links.
        - Never disclose passwords.
        """,

        "Password Security":
        """
        Weak passwords can expose digital health systems.

        Prevention:
        - Use long, unique passwords.
        - Enable multi-factor authentication.
        - Never share login credentials.
        """,

        "Patient Confidentiality":
        """
        Health information must be handled responsibly.

        Prevention:
        - Access only information needed for your role.
        - Avoid sharing participant information publicly.
        - Use approved secure communication channels.
        """,

        "Data Protection":
        """
        Health programme information should be protected
        against unauthorized access, modification,
        disclosure and loss.

        Prevention:
        - Use access permissions.
        - Maintain secure backups.
        - Follow organizational data protection policies.
        """
    }

    for title, content in lessons.items():

        with st.expander(title):

            st.markdown(content)

    st.divider()

    st.subheader("Knowledge Assessment")

    questions = [
        {
            "question": "What is phishing?",
            "options": [
                "A type of deceptive cyberattack",
                "A health promotion strategy",
                "A database backup method"
            ],
            "answer": "A type of deceptive cyberattack"
        },
        {
            "question": "Why is patient confidentiality important?",
            "options": [
                "To increase unauthorized access",
                "To protect private health information",
                "To publish participant records"
            ],
            "answer": "To protect private health information"
        },
        {
            "question": "What should a health worker do with a suspicious email?",
            "options": [
                "Click every link",
                "Forward it to everyone",
                "Verify and report it through approved channels"
            ],
            "answer": "Verify and report it through approved channels"
        }
    ]

    score = 0

    for i, question in enumerate(questions):

        answer = st.radio(
            question["question"],
            question["options"],
            key=f"quiz_{i}"
        )

        if answer == question["answer"]:

            score += 1

    if st.button("Submit Knowledge Assessment"):

        st.success(
            f"Your score: {score}/{len(questions)}"
        )

        if score == len(questions):

            st.balloons()

            st.write(
                "Excellent! You answered all questions correctly."
            )

        else:

            st.info(
                "Review the educational materials and try again."
            )

# ============================================================
# 15. ABOUT THE PROJECT
# ============================================================

elif page == "About the Project":

    st.header("📚 About HealthShield")

    st.subheader("Project Aim")

    st.write("""
    To develop a Python-based cybersecurity monitoring
    prototype for protecting digital information used
    in health education and health promotion programmes.
    """)

    st.subheader("Specific Objectives")

    st.markdown("""
    1. Identify potential cybersecurity risks affecting
       digital health promotion information.

    2. Develop a system for monitoring simulated access logs.

    3. Detect unauthorized access and suspicious
       digital activities.

    4. Demonstrate potential public health implications
       of cybersecurity incidents.

    5. Promote cybersecurity awareness among health workers.
    """)

    st.subheader("Cybersecurity Principles")

    st.markdown("""
    - **Confidentiality:** Protecting private information.
    - **Integrity:** Protecting information against
      unauthorized modification.
    - **Availability:** Ensuring authorized users can
      access information when needed.
    """)

    st.subheader("Research Methodology")

    st.write("""
    This prototype uses synthetic health programme data,
    simulated staff activities, role-based permission rules,
    and rule-based anomaly detection.
    """)

    st.subheader("Project Limitations")

    st.markdown("""
    - Synthetic rather than real participant records.
    - Rule-based rather than advanced machine learning detection.
    - No real network monitoring.
    - No actual user authentication.
    - No confirmed breach investigation.
    """)

    st.subheader("Future Development")

    st.markdown("""
    - Real-time security monitoring.
    - Secure authentication.
    - Machine learning anomaly detection.
    - Encrypted data storage.
    - Integration with digital health information systems.
    """)

# ============================================================
# 16. FOOTER
# ============================================================

st.sidebar.divider()

st.sidebar.caption(
    "HealthShield | Health Education × Cybersecurity"
)

st.sidebar.caption(
    "Educational demonstration prototype | 2026"
)
